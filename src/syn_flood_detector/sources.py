"""Traffic sources: turn real packets into PacketEvent objects.

The detector only understands PacketEvent, so every source's job is the same:
read TCP packets from somewhere and hand over the handshake packets
(SYN and SYN-ACK) as PacketEvents.

    live_events(...)   - sniff a network interface in real time (needs root)
    pcap_events(...)   - read a .pcap / .pcapng capture file (e.g. from Wireshark)
    write_pcap(...)    - export PacketEvents (e.g. the simulator) to a .pcap file
                         you can open in Wireshark

All three need the optional `scapy` dependency:  pip install -e ".[live]"
The import is done lazily so the rest of the tool works without it.
"""

from __future__ import annotations

import threading
import time
from typing import Callable, Iterable, List, Optional, Set

from .events import PacketEvent


class ScapyMissingError(RuntimeError):
    pass


def _scapy():
    try:
        import scapy.all as scapy  # noqa: WPS433 (lazy import is intentional)
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise ScapyMissingError(
            "This feature needs scapy. Install it with:  pip install -e \".[live]\""
        ) from exc
    return scapy


def bpf_filter(port: Optional[int] = None) -> str:
    """Kernel-level capture filter: only TCP packets with the SYN flag set.

    That covers both the client's SYN and the server's SYN-ACK, which is all
    the detector needs. Filtering in the kernel keeps CPU use low even during
    a flood, because the thousands of other packets are never copied to us.
    """
    flt = "tcp and (tcp[tcpflags] & tcp-syn != 0)"
    if port is not None:
        flt += f" and port {int(port)}"
    return flt


def packet_to_event(pkt) -> Optional[PacketEvent]:
    """Convert one scapy packet to a PacketEvent, or None if it's not relevant."""
    scapy = _scapy()
    if scapy.TCP not in pkt:
        return None
    if scapy.IP in pkt:
        ip = pkt[scapy.IP]
    elif scapy.IPv6 in pkt:
        ip = pkt[scapy.IPv6]
    else:
        return None
    tcp = pkt[scapy.TCP]
    flags = str(tcp.flags)
    if "S" not in flags:
        return None
    # For a SYN-ACK the "service port" is the source port (server side).
    port = int(tcp.sport) if "A" in flags else int(tcp.dport)
    return PacketEvent(
        ts=float(pkt.time),
        src_ip=str(ip.src),
        dst_ip=str(ip.dst),
        dst_port=port,
        flags="SA" if "A" in flags else "S",
    )


def pcap_events(path: str, port: Optional[int] = None) -> List[PacketEvent]:
    """Read a capture file and return its handshake packets in time order."""
    scapy = _scapy()
    events: List[PacketEvent] = []
    with scapy.PcapReader(path) as reader:
        for pkt in reader:
            ev = packet_to_event(pkt)
            if ev is None:
                continue
            if port is not None and ev.dst_port != port:
                continue
            events.append(ev)
    events.sort(key=lambda e: e.ts)
    return events


def local_addresses(iface: Optional[str] = None) -> Set[str]:
    """IP addresses that belong to this machine (IPv4 of the interface + IPv6)."""
    scapy = _scapy()
    addrs: Set[str] = set()
    try:
        addrs.add(str(scapy.get_if_addr(iface or scapy.conf.iface)))
    except Exception:
        pass
    try:
        for addr, _scope, _ifc in scapy.in6_getifaddr():
            addrs.add(str(addr).split("%")[0])
    except Exception:
        pass
    addrs.discard("0.0.0.0")
    addrs.discard("")
    return addrs


def is_inbound(ev: PacketEvent, local: Set[str]) -> bool:
    """True for handshakes someone else starts with THIS machine.

    A SYN counts when it is addressed to us; a SYN-ACK counts when we send it
    (we're answering). Connections this machine opens to the internet are
    ignored, so a busy laptop never mistakes its own browsing for a flood.
    """
    if ev.flags == "SA":
        return ev.src_ip in local
    return ev.dst_ip in local


def live_events(
    iface: Optional[str] = None,
    port: Optional[int] = None,
    duration: Optional[float] = None,
    on_event: Optional[Callable[[PacketEvent], None]] = None,
    on_tick: Optional[Callable[[float], None]] = None,
    tick_interval: float = 1.0,
) -> None:
    """Sniff an interface and call on_event(PacketEvent) for every SYN / SYN-ACK.

    on_tick(now) is called about every tick_interval seconds from a helper
    thread, so windows can close on the clock while the line is quiet.
    Blocks until `duration` seconds pass (or forever if None / Ctrl+C).
    Requires root/admin privileges to open the interface.
    """
    scapy = _scapy()
    stop = threading.Event()
    if on_tick is not None:
        def _ticker() -> None:
            while not stop.wait(tick_interval):
                on_tick(time.time())
        threading.Thread(target=_ticker, daemon=True).start()
    try:
        _sniff(scapy, iface, port, duration, on_event)
    finally:
        stop.set()


def _sniff(scapy, iface, port, duration, on_event) -> None:

    def _handle(pkt) -> None:
        ev = packet_to_event(pkt)
        if ev is None or on_event is None:
            return
        if port is not None and ev.dst_port != port:
            return
        on_event(ev)

    try:
        scapy.sniff(iface=iface, filter=bpf_filter(port), prn=_handle,
                    store=False, timeout=duration)
    except scapy.Scapy_Exception as exc:
        if "filter" not in str(exc).lower():
            raise
        # No libpcap to compile the kernel (BPF) filter: fall back to filtering
        # in Python. Works the same, just uses more CPU under heavy traffic.
        import sys
        print("[warn] Kernel capture filter unavailable (libpcap missing); "
              "filtering in Python instead. Install libpcap for better "
              "performance.", file=sys.stderr)

        def _is_syn(pkt) -> bool:
            return scapy.TCP in pkt and "S" in str(pkt[scapy.TCP].flags)

        scapy.sniff(iface=iface, lfilter=_is_syn, prn=_handle,
                    store=False, timeout=duration)


def write_pcap(events: Iterable[PacketEvent], path: str) -> int:
    """Export PacketEvents to a .pcap file (opens in Wireshark). Returns count."""
    scapy = _scapy()
    packets = []
    for ev in events:
        if ev.flags == "SA":
            tcp = scapy.TCP(sport=ev.dst_port, dport=40000, flags="SA")
        else:
            tcp = scapy.TCP(sport=40000, dport=ev.dst_port, flags="S")
        pkt = scapy.Ether() / scapy.IP(src=ev.src_ip, dst=ev.dst_ip) / tcp
        pkt.time = ev.ts
        packets.append(pkt)
    scapy.wrpcap(path, packets)
    return len(packets)
