"""The single data model the detection engine consumes.

Keeping the engine decoupled from *how* packets arrive means the exact same
detector runs over synthetic lab traffic, a replayed pcap, or live capture.
A source just needs to emit PacketEvent objects.
"""

from __future__ import annotations

from dataclasses import dataclass

# TCP flag bits we care about for SYN-flood detection.
SYN = "S"
ACK = "A"


@dataclass(frozen=True, slots=True)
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
