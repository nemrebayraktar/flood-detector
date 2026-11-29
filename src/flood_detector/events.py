"""Data models the detection engines consume.

Keeping the engines decoupled from *how* packets arrive means the exact same
detectors run over synthetic lab traffic, a replayed pcap, or live capture.

    PacketEvent   - one TCP handshake packet (SYN or SYN-ACK). This is all the
                    original SYN-flood engine sees, and it is unchanged.
    PacketRecord  - one packet of any protocol (TCP, UDP, ICMP) with its size
                    and ports. The UDP / ICMP / amplification detectors and the
                    traffic overview use this. A TCP SYN record converts to a
                    PacketEvent with to_syn_event().
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

# TCP flag bits we care about for SYN-flood detection.
SYN = "S"
ACK = "A"

# ICMP types (IPv4 / IPv6) the detectors care about.
ICMP_ECHO_REQUEST = {4: 8, 6: 128}
ICMP_UNREACHABLE = {4: 3, 6: 1}


@dataclass(frozen=True)
class PacketEvent:
    """A minimal, transport-agnostic view of one observed TCP packet."""

    ts: float          # epoch seconds (monotonic within a run is enough)
    src_ip: str        # source address
    dst_ip: str        # destination address (the service we are protecting)
    dst_port: int      # destination port
    flags: str         # TCP flags, e.g. "S" (SYN), "SA" (SYN-ACK), "A" (ACK)

    @property
    def is_syn(self) -> bool:
        """A bare SYN: connection-open attempt, no ACK yet."""
        return SYN in self.flags and ACK not in self.flags

    @property
    def is_syn_ack(self) -> bool:
        """A SYN-ACK: the server answering a legitimate handshake."""
        return SYN in self.flags and ACK in self.flags


@dataclass(frozen=True)
class PacketRecord:
    """One observed IP packet of any protocol."""

    ts: float
    proto: str                     # "tcp" | "udp" | "icmp"
    src_ip: str
    dst_ip: str
    sport: int = 0                 # 0 for ICMP
    dport: int = 0
    size: int = 0                  # bytes on the wire (IP length)
    flags: str = ""                # TCP flags, e.g. "S", "SA", "A", "PA"
    icmp_type: Optional[int] = None
    family: int = 4                # 4 or 6

    @property
    def is_tcp_syn_or_synack(self) -> bool:
        return self.proto == "tcp" and SYN in self.flags

    @property
    def is_echo_request(self) -> bool:
        return self.proto == "icmp" and self.icmp_type == ICMP_ECHO_REQUEST[self.family]

    @property
    def is_unreachable(self) -> bool:
        return self.proto == "icmp" and self.icmp_type == ICMP_UNREACHABLE[self.family]

    def to_syn_event(self) -> Optional[PacketEvent]:
        """The PacketEvent the SYN engine expects, or None if not a handshake."""
        if not self.is_tcp_syn_or_synack:
            return None
        if ACK in self.flags:
            # SYN-ACK: the "service port" is the server side, i.e. our source port.
            return PacketEvent(self.ts, self.src_ip, self.dst_ip, self.sport, "SA")
        return PacketEvent(self.ts, self.src_ip, self.dst_ip, self.dport, "S")
