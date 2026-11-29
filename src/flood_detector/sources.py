"""Traffic sources: turn real packets into PacketRecord / PacketEvent objects.

    live_records(...)   - sniff a network interface in real time (needs root)
    pcap_records(...)   - read a .pcap / .pcapng capture file (e.g. Wireshark)
    pcap_events(...)    - same, but only TCP handshakes as PacketEvents
    write_pcap(...)     - export records or events (e.g. the simulator) to .pcap
    local_addresses()   - this machine's own IPs, to tell inbound from outbound

All of these need the optional `scapy` dependency:  pip install -e ".[live]"
The import is done lazily so the rest of the tool works without it.
"""

from __future__ import annotations

import socket
import sys
import threading
import time
from typing import Callable, Iterable, List, Optional, Sequence, Set, Union

from .events import PacketEvent, PacketRecord

ALL_PROTOCOLS = ("syn", "udp", "icmp")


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


# --------------------------------------------------------------------------- #
# Capture filter
# --------------------------------------------------------------------------- #
def bpf_filter(protocols: Sequence[str] = ALL_PROTOCOLS, all_traffic: bool = False,
               port: Optional[int] = None) -> str:
    """Kernel-level (BPF) capture filter.

    Filtering in the kernel keeps CPU use low during a flood: packets we don't
    need are never copied to Python.
      syn  -> TCP packets with the SYN flag (SYN and SYN-ACK), IPv4 and IPv6
      udp  -> every UDP packet (floods, amplification, solicited replies)
      icmp -> ICMP and ICMPv6 (ping floods, "port unreachable" replies)
    all_traffic captures every IP packet, for a complete in/out overview.
    """
    if all_traffic:
        return "ip or ip6"
    parts = []
    if "syn" in protocols:
        syn4 = "(tcp and tcp[tcpflags] & tcp-syn != 0)"
        # IPv6: TCP flags byte is at offset 40 (IPv6 header) + 13; this
        # assumes no extension headers, which covers normal traffic.
        syn6 = "(ip6 and tcp and ip6[53] & 2 != 0)"
        tcp = f"({syn4} or {syn6})"
        if port is not None:
            tcp = f"({tcp} and port {int(port)})"
        parts.append(tcp)
    if "udp" in protocols:
        parts.append("udp")
    if "icmp" in protocols:
        parts.append("icmp or icmp6")
    return " or ".join(parts) if parts else "ip or ip6"


def _python_filter(protocols: Sequence[str], all_traffic: bool):
    """Same selection as bpf_filter, evaluated in Python (no libpcap)."""
    def keep(rec: Optional[PacketRecord]) -> bool:
        if rec is None:
            return False
        if all_traffic:
            return True
        if rec.proto == "tcp":
            return "syn" in protocols and "S" in rec.flags
        if rec.proto == "udp":
            return "udp" in protocols
        if rec.proto == "icmp":
            return "icmp" in protocols
        return False
    return keep


# --------------------------------------------------------------------------- #
# Packet conversion
# --------------------------------------------------------------------------- #
def packet_to_record(pkt) -> Optional[PacketRecord]:
    """Convert one scapy packet to a PacketRecord, or None if it isn't IP."""
    scapy = _scapy()
    if scapy.IP in pkt:
        ip = pkt[scapy.IP]
        family = 4
        size = int(ip.len) if ip.len is not None else len(ip)
    elif scapy.IPv6 in pkt:
        ip = pkt[scapy.IPv6]
        family = 6
        size = (int(ip.plen) + 40) if ip.plen is not None else len(ip)
    else:
        return None
    ts = float(pkt.time)
    src, dst = str(ip.src), str(ip.dst)

    if scapy.TCP in pkt:
        tcp = pkt[scapy.TCP]
        return PacketRecord(ts, "tcp", src, dst, int(tcp.sport), int(tcp.dport),
                            size, str(tcp.flags), None, family)
    if scapy.UDP in pkt:
        udp = pkt[scapy.UDP]
        return PacketRecord(ts, "udp", src, dst, int(udp.sport), int(udp.dport),
                            size, "", None, family)
    if family == 4 and scapy.ICMP in pkt:
        return PacketRecord(ts, "icmp", src, dst, 0, 0, size, "",
                            int(pkt[scapy.ICMP].type), 4)
    if family == 6 and int(ip.nh) == 58:
        icmp_type = getattr(ip.payload, "type", None)
        if icmp_type is not None:
            return PacketRecord(ts, "icmp", src, dst, 0, 0, size, "",
                                int(icmp_type), 6)
    return None


def packet_to_event(pkt) -> Optional[PacketEvent]:
    """Convert one scapy packet to a TCP handshake PacketEvent, or None."""
    rec = packet_to_record(pkt)
    return rec.to_syn_event() if rec is not None else None


def pcap_records(path: str) -> List[PacketRecord]:
    """Read a capture file and return its IP packets in time order."""
    scapy = _scapy()
    records: List[PacketRecord] = []
    with scapy.PcapReader(path) as reader:
        for pkt in reader:
            rec = packet_to_record(pkt)
            if rec is not None:
                records.append(rec)
    records.sort(key=lambda r: r.ts)
    return records


def pcap_events(path: str, port: Optional[int] = None) -> List[PacketEvent]:
    """Read a capture file and return its TCP handshake packets in time order."""
    events: List[PacketEvent] = []
    for rec in pcap_records(path):
        ev = rec.to_syn_event()
        if ev is None or (port is not None and ev.dst_port != port):
            continue
        events.append(ev)
    return events


# --------------------------------------------------------------------------- #
# Direction: inbound vs outbound
# --------------------------------------------------------------------------- #
def _socket_addresses() -> Set[str]:
    """Primary IPv4/IPv6 addresses via the OS routing table.

    connect() on a UDP socket picks the outgoing address without sending any
    packet, so this works offline and needs no privileges.
    """
    found: Set[str] = set()
    for family, target in ((socket.AF_INET, ("192.0.2.1", 9)),
                           (socket.AF_INET6, ("2001:db8::1", 9))):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect(target)
                found.add(s.getsockname()[0])
        except OSError:
            pass
    return found


def local_addresses(iface: Optional[str] = None) -> Set[str]:
    """IP addresses that belong to this machine (all interfaces, IPv4 + IPv6).

    Several methods are combined because none works everywhere: scapy's
    interface table, scapy's IPv6 list and the OS routing table.
    """
    scapy = _scapy()
    addrs: Set[str] = set()
    try:
        addrs.add(str(scapy.get_if_addr(iface or scapy.conf.iface)))
    except Exception:
        pass
    try:
        for ifc in scapy.conf.ifaces.values():
            ip = getattr(ifc, "ip", None)
            if ip:
                addrs.add(str(ip))
            for group in (getattr(ifc, "ips", None) or {}).values():
                addrs.update(str(a) for a in group)
    except Exception:
        pass
    try:
        for addr, _scope, _ifc in scapy.in6_getifaddr():
            addrs.add(str(addr))
    except Exception:
        pass
    addrs |= _socket_addresses()
    cleaned = {a.split("%")[0] for a in addrs}
    cleaned -= {"", "0.0.0.0", "::"}
    return cleaned


def describe_addresses(addrs: Set[str], limit: int = 3) -> str:
    """Readable summary: IPv4 first, then global IPv6, link-local last."""
    def rank(a: str):
        if ":" not in a:
            return (0, a.startswith("127."), a)
        return (1 if not a.lower().startswith("fe80") else 2, a == "::1", a)
    ordered = sorted(addrs, key=rank)
    shown = ", ".join(ordered[:limit])
    extra = f" (+{len(ordered) - limit} more)" if len(ordered) > limit else ""
    return shown + extra


def is_inbound(ev: PacketEvent, local: Set[str]) -> bool:
    """True for TCP handshakes someone else starts with THIS machine.

    A SYN counts when it is addressed to us; a SYN-ACK counts when we send it
    (we're answering). Connections this machine opens to the internet are
    ignored, so a busy laptop never mistakes its own browsing for a flood.
    """
    if ev.flags == "SA":
        return ev.src_ip in local
    return ev.dst_ip in local


def direction(rec: PacketRecord, local: Set[str]) -> str:
    """'in' (addressed to us), 'out' (sent by us) or 'other'."""
    if rec.dst_ip in local:
        return "in"
    if rec.src_ip in local:
        return "out"
    return "other"


# --------------------------------------------------------------------------- #
# Live capture
# --------------------------------------------------------------------------- #
class _Dedupe:
    """Remembers recently seen raw packets to drop loopback double-captures."""

    def __init__(self, window_s: float = 0.005, size: int = 1024) -> None:
        from collections import OrderedDict
        self.window_s = window_s
        self.size = size
        self._seen: "OrderedDict[int, float]" = OrderedDict()

    def seen(self, pkt) -> bool:
        key = hash(bytes(pkt))
        now = float(pkt.time)
        last = self._seen.get(key)
        self._seen[key] = now
        self._seen.move_to_end(key)
        if len(self._seen) > self.size:
            self._seen.popitem(last=False)
        return last is not None and now - last < self.window_s


def live_records(
    iface: Optional[str] = None,
    protocols: Sequence[str] = ALL_PROTOCOLS,
    all_traffic: bool = False,
    port: Optional[int] = None,
    duration: Optional[float] = None,
    on_record: Optional[Callable[[PacketRecord], None]] = None,
    on_tick: Optional[Callable[[float], None]] = None,
    tick_interval: float = 1.0,
) -> None:
    """Sniff an interface and call on_record(PacketRecord) for each packet.

    on_tick(now) is called about every tick_interval seconds from a helper
    thread, so windows close on the clock while the line is quiet.
    Blocks until `duration` seconds pass (or forever if None / Ctrl+C).
    Requires root/admin privileges to open the interface.
    """
    scapy = _scapy()
    keep = _python_filter(protocols, all_traffic)
    # On loopback some capture paths (scapy without libpcap on Linux) see every
    # packet twice: once going out, once coming in. Drop identical copies that
    # arrive within a few milliseconds. Real interfaces are unaffected.
    dedupe = _Dedupe() if str(iface or "").startswith("lo") else None

    def _handle(pkt) -> None:
        if dedupe is not None and dedupe.seen(pkt):
            return
        rec = packet_to_record(pkt)
        if on_record is not None and keep(rec):
            on_record(rec)

    stop = threading.Event()
    if on_tick is not None:
        def _ticker() -> None:
            while not stop.wait(tick_interval):
                on_tick(time.time())
        threading.Thread(target=_ticker, daemon=True).start()
    try:
        try:
            scapy.sniff(iface=iface, filter=bpf_filter(protocols, all_traffic, port),
                        prn=_handle, store=False, timeout=duration)
        except scapy.Scapy_Exception as exc:
            if "filter" not in str(exc).lower():
                raise
            # No libpcap to compile the kernel (BPF) filter: filter in Python.
            # Same result, more CPU under heavy traffic.
            print("[warn] Kernel capture filter unavailable (libpcap missing); "
                  "filtering in Python instead. Install libpcap for better "
                  "performance.", file=sys.stderr)
            scapy.sniff(iface=iface, prn=_handle, store=False, timeout=duration)
    finally:
        stop.set()


# --------------------------------------------------------------------------- #
# pcap export
# --------------------------------------------------------------------------- #
def _event_to_record(ev: PacketEvent) -> PacketRecord:
    if ev.flags == "SA":
        return PacketRecord(ev.ts, "tcp", ev.src_ip, ev.dst_ip, ev.dst_port, 40000,
                            44, "SA")
    return PacketRecord(ev.ts, "tcp", ev.src_ip, ev.dst_ip, 40000, ev.dst_port, 44, "S")


# Fixed, locally administered MAC addresses for exported packets. Leaving the
# Ethernet addresses blank makes scapy look them up (ARP / interface queries),
# which needs root on macOS (/dev/bpf) and Npcap on Windows. A simulated
# capture doesn't need real MACs.
_SIM_SRC_MAC = "02:00:00:00:00:01"
_SIM_DST_MAC = "02:00:00:00:00:02"


def write_pcap(items: Iterable[Union[PacketRecord, PacketEvent]], path: str) -> int:
    """Export records or events to a .pcap file (opens in Wireshark).

    Works without root or a capture driver on every OS."""
    scapy = _scapy()
    with scapy.PcapWriter(path, sync=False) as writer:
        count = 0
        for item in items:
            rec = _event_to_record(item) if isinstance(item, PacketEvent) else item
            v6 = ":" in rec.src_ip or ":" in rec.dst_ip
            ip = (scapy.IPv6(src=rec.src_ip, dst=rec.dst_ip) if v6
                  else scapy.IP(src=rec.src_ip, dst=rec.dst_ip))
            header = 40 if v6 else 20
            if rec.proto == "tcp":
                l4 = scapy.TCP(sport=rec.sport, dport=rec.dport, flags=rec.flags or "S")
                l4_len = 20
            elif rec.proto == "udp":
                l4 = scapy.UDP(sport=rec.sport, dport=rec.dport)
                l4_len = 8
            else:
                if v6:
                    l4 = scapy.ICMPv6Unknown(type=rec.icmp_type or 128)
                else:
                    l4 = scapy.ICMP(type=rec.icmp_type if rec.icmp_type is not None else 8)
                l4_len = 8
            pad = max(rec.size - header - l4_len, 0)
            pkt = scapy.Ether(src=_SIM_SRC_MAC, dst=_SIM_DST_MAC) / ip / l4
            if pad:
                pkt = pkt / scapy.Raw(b"\x00" * pad)
            pkt.time = rec.ts
            writer.write(pkt)
            count += 1
    return count
