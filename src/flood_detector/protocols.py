"""Multi-protocol flood detection: TCP SYN, UDP, ICMP and amplification.

FloodDetector cuts traffic into fixed, back-to-back time windows and judges
four kinds of flood in each one:

  SYN flood      the original engine (detector.compute_syn_window), unchanged:
                 high SYN rate AND most handshakes left half-open.

  UDP flood      UDP has no handshake, so "half-open" has no meaning. The
                 equivalent signal is whether a packet was ASKED for. When this
                 machine sends UDP to server:port, replies from that server:port
                 are *solicited* (DNS answers, QUIC/HTTP3 video streams, games).
                 Packets nobody asked for are *unsolicited*. A flood is a high
                 rate of unsolicited UDP. A heavy QUIC download is all
                 solicited, so it is never mistaken for an attack.

  ICMP flood     a high rate of inbound echo requests (ping flood).

  Amplification  an attacker spoofs our address in tiny queries to public
                 DNS / NTP / memcached / ... servers, which send us big
                 answers we never asked for. Detected as a high byte rate of
                 unsolicited UDP coming FROM well-known reflector ports.
                 These packets are counted here, not in the UDP flood, so each
                 attack gets the right name.

It also keeps a small traffic overview per window: packets and bytes in/out
per protocol, top remote hosts and the most-hit local ports.

`local` is the set of this machine's addresses, which decides what is inbound.
With local=None every packet is treated as inbound (no direction information,
e.g. a capture from somewhere else); solicited tracking is then impossible and
all UDP counts as unsolicited.
"""

from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .detector import DetectorConfig, WindowStats, compute_syn_window
from .events import PacketEvent, PacketRecord

# Source ports of services commonly abused as amplifiers.
REFLECTOR_PORTS: Dict[int, str] = {
    19: "CHARGEN",
    53: "DNS",
    123: "NTP",
    161: "SNMP",
    389: "CLDAP",
    1900: "SSDP",
    3702: "WS-Discovery",
    11211: "memcached",
}

ATTACK_KINDS = ("syn", "udp", "icmp", "amp")
ATTACK_LABELS = {
    "syn": "SYN flood",
    "udp": "UDP flood",
    "icmp": "ICMP flood",
    "amp": "Amplification attack",
}

MIN_PACKETS_FOR_RATIO = 20


@dataclass
class FloodConfig:
    window_seconds: float = 5.0
    syn: DetectorConfig = field(default_factory=DetectorConfig)
    udp_rate_threshold: float = 500.0       # unsolicited inbound UDP packets/s
    icmp_rate_threshold: float = 100.0      # inbound echo requests/s
    amp_bytes_threshold: float = 300_000.0  # unsolicited reflector bytes/s (~2.4 Mbit/s)
    solicited_ttl: float = 120.0            # how long an outbound flow "asks" for replies
    port: Optional[int] = None              # SYN engine: only this service port

    def __post_init__(self) -> None:
        self.syn.window_seconds = self.window_seconds


# --------------------------------------------------------------------------- #
# Per-window results
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class UdpStats:
    packets: int                 # inbound UDP, excluding amplification traffic
    rate: float
    unsolicited: int
    unsolicited_rate: float
    unsolicited_ratio: float
    ratio_valid: bool
    unique_sources: int          # among unsolicited packets
    unique_ports: int            # distinct local ports hit by unsolicited packets
    top_source: Optional[str]
    unreachable_sent: int        # ICMP "port unreachable" replies we sent
    is_attack: bool


@dataclass(frozen=True)
class IcmpStats:
    echo_requests: int
    rate: float
    unique_sources: int
    top_source: Optional[str]
    is_attack: bool


@dataclass(frozen=True)
class AmpStats:
    packets: int
    rate: float
    bytes_rate: float
    unique_sources: int
    top_source: Optional[str]
    top_service: Optional[str]
    is_attack: bool


@dataclass(frozen=True)
class Overview:
    in_packets: Dict[str, int]
    out_packets: Dict[str, int]
    in_bytes: Dict[str, int]
    out_bytes: Dict[str, int]
    top_remote: List[Tuple[str, int]]          # (ip, bytes in+out)
    top_ports: List[Tuple[str, int]]           # ("udp/53", inbound packets)

    @property
    def total_in_bytes(self) -> int:
        return sum(self.in_bytes.values())

    @property
    def total_out_bytes(self) -> int:
        return sum(self.out_bytes.values())


@dataclass(frozen=True)
class TrafficWindow:
    window_start: float
    window_end: float
    syn: WindowStats
    udp: UdpStats
    icmp: IcmpStats
    amp: AmpStats
    overview: Overview

    @property
    def attacks(self) -> List[str]:
        return [k for k in ATTACK_KINDS if getattr(self, k).is_attack]

    @property
    def is_attack(self) -> bool:
        return bool(self.attacks)

    @property
    def is_idle(self) -> bool:
        o = self.overview
        return (self.syn.syn_count == 0 and not any(o.in_packets.values()))

    @property
    def span(self) -> float:
        return max(self.window_end - self.window_start, 1e-9)


# --------------------------------------------------------------------------- #
# Solicited-UDP tracking
# --------------------------------------------------------------------------- #
class OutboundTracker:
    """Remembers which (remote ip, remote port, local port) we recently sent to."""

    def __init__(self, ttl: float, max_entries: int = 100_000) -> None:
        self.ttl = ttl
        self.max_entries = max_entries
        self._seen: "OrderedDict[Tuple[str, int, int], float]" = OrderedDict()

    def sent(self, rec: PacketRecord) -> None:
        key = (rec.dst_ip, rec.dport, rec.sport)
        self._seen[key] = rec.ts
        self._seen.move_to_end(key)
        while len(self._seen) > self.max_entries:
            self._seen.popitem(last=False)

    def solicited(self, rec: PacketRecord) -> bool:
        seen = self._seen.get((rec.src_ip, rec.sport, rec.dport))
        return seen is not None and rec.ts - seen <= self.ttl


def _top(counter: Counter) -> Tuple[Optional[str], int]:
    if not counter:
        return None, 0
    key, hits = counter.most_common(1)[0]
    return key, hits


# --------------------------------------------------------------------------- #
# The detector
# --------------------------------------------------------------------------- #
class FloodDetector:
    """Feed it PacketRecords in time order (or tick it on a clock)."""

    def __init__(self, config: Optional[FloodConfig] = None,
                 local: Optional[Set[str]] = None) -> None:
        self.config = config or FloodConfig()
        self.local = set(local) if local else None
        self.tracker = OutboundTracker(self.config.solicited_ttl)
        self._start: Optional[float] = None
        self._syn: List[PacketEvent] = []
        self._items: List[Tuple[PacketRecord, str, bool]] = []  # rec, dir, solicited

    # -- direction ---------------------------------------------------------- #
    def _direction(self, rec: PacketRecord) -> str:
        if self.local is None:
            return "in"
        if rec.dst_ip in self.local:
            return "in"
        if rec.src_ip in self.local:
            return "out"
        return "other"

    # -- feeding ------------------------------------------------------------ #
    def update(self, rec: PacketRecord) -> Optional[TrafficWindow]:
        size = self.config.window_seconds
        if self._start is None:
            self._start = rec.ts
        closed = None
        if rec.ts >= self._start + size:
            end = self._start + size
            closed = self._close(end)
            # Skip over long silent gaps (replays) instead of emitting
            # hundreds of empty windows; live mode emits idle windows via tick().
            self._start = end if rec.ts < end + size else rec.ts
        self._add(rec)
        return closed

    def tick(self, now: float) -> Optional[TrafficWindow]:
        """Close the window on the clock (live mode). First call starts the clock."""
        if self._start is None:
            self._start = now
            return None
        size = self.config.window_seconds
        if now >= self._start + size:
            end = self._start + size
            closed = self._close(end)
            self._start = end if now < end + size else now
            return closed
        return None

    def flush(self) -> Optional[TrafficWindow]:
        if self._start is None or (not self._items and not self._syn):
            return None
        last = max([r.ts for r, _, _ in self._items] + [e.ts for e in self._syn])
        closed = self._close(max(last, self._start + 1e-6))
        self._start = None
        return closed

    def _add(self, rec: PacketRecord) -> None:
        d = self._direction(rec)
        if d == "other":
            return
        solicited = False
        if rec.proto == "udp":
            if d == "out":
                self.tracker.sent(rec)
            elif self.local is not None:
                solicited = self.tracker.solicited(rec)
        ev = rec.to_syn_event()
        if ev is not None and self._syn_counts(ev, d):
            self._syn.append(ev)
        self._items.append((rec, d, solicited))

    def _syn_counts(self, ev: PacketEvent, d: str) -> bool:
        # Inbound handshakes only: SYNs to us, SYN-ACKs we send back.
        if self.local is not None:
            if ev.flags == "SA" and d != "out":
                return False
            if ev.flags == "S" and d != "in":
                return False
        port = self.config.port
        return port is None or ev.dst_port == port

    # -- judging ------------------------------------------------------------ #
    def _close(self, end: float) -> TrafficWindow:
        start = self._start if self._start is not None else end
        span = max(end - start, 1e-9)
        cfg = self.config
        syn = compute_syn_window(self._syn, start, end, cfg.syn)

        udp_n = udp_unsol = unreach = 0
        udp_src: Counter = Counter()
        udp_ports: Set[int] = set()
        amp_n = amp_bytes = 0
        amp_src: Counter = Counter()
        amp_svc: Counter = Counter()
        icmp_n = 0
        icmp_src: Counter = Counter()

        in_pk: Counter = Counter()
        out_pk: Counter = Counter()
        in_b: Counter = Counter()
        out_b: Counter = Counter()
        remote: Counter = Counter()
        ports: Counter = Counter()

        for rec, d, solicited in self._items:
            if d == "in":
                in_pk[rec.proto] += 1
                in_b[rec.proto] += rec.size
                remote[rec.src_ip] += rec.size
                if rec.proto in ("tcp", "udp"):
                    ports[f"{rec.proto}/{rec.dport}"] += 1
            else:
                out_pk[rec.proto] += 1
                out_b[rec.proto] += rec.size
                remote[rec.dst_ip] += rec.size

            if rec.proto == "udp" and d == "in":
                if not solicited and rec.sport in REFLECTOR_PORTS:
                    amp_n += 1
                    amp_bytes += rec.size
                    amp_src[rec.src_ip] += 1
                    amp_svc[REFLECTOR_PORTS[rec.sport]] += 1
                    continue
                udp_n += 1
                if not solicited:
                    udp_unsol += 1
                    udp_src[rec.src_ip] += 1
                    udp_ports.add(rec.dport)
            elif rec.proto == "icmp":
                if d == "in" and rec.is_echo_request:
                    icmp_n += 1
                    icmp_src[rec.src_ip] += 1
                elif d == "out" and rec.is_unreachable:
                    unreach += 1

        udp_valid = udp_n >= MIN_PACKETS_FOR_RATIO
        udp_unsol_rate = udp_unsol / span
        udp = UdpStats(
            packets=udp_n,
            rate=udp_n / span,
            unsolicited=udp_unsol,
            unsolicited_rate=udp_unsol_rate,
            unsolicited_ratio=(udp_unsol / udp_n) if udp_valid else 0.0,
            ratio_valid=udp_valid,
            unique_sources=len(udp_src),
            unique_ports=len(udp_ports),
            top_source=_top(udp_src)[0],
            unreachable_sent=unreach,
            is_attack=udp_unsol_rate >= cfg.udp_rate_threshold,
        )
        icmp_rate = icmp_n / span
        icmp = IcmpStats(
            echo_requests=icmp_n,
            rate=icmp_rate,
            unique_sources=len(icmp_src),
            top_source=_top(icmp_src)[0],
            is_attack=icmp_rate >= cfg.icmp_rate_threshold,
        )
        amp_bps = amp_bytes / span
        amp = AmpStats(
            packets=amp_n,
            rate=amp_n / span,
            bytes_rate=amp_bps,
            unique_sources=len(amp_src),
            top_source=_top(amp_src)[0],
            top_service=_top(amp_svc)[0],
            is_attack=amp_bps >= cfg.amp_bytes_threshold,
        )
        overview = Overview(
            in_packets=dict(in_pk), out_packets=dict(out_pk),
            in_bytes=dict(in_b), out_bytes=dict(out_b),
            top_remote=remote.most_common(5),
            top_ports=ports.most_common(5),
        )
        self._syn = []
        self._items = []
        return TrafficWindow(start, end, syn, udp, icmp, amp, overview)


def run_records(detector: FloodDetector, records: List[PacketRecord]) -> List[TrafficWindow]:
    """Push a full list of records through, return all windows."""
    out: List[TrafficWindow] = []
    for rec in records:
        w = detector.update(rec)
        if w is not None:
            out.append(w)
    tail = detector.flush()
    if tail is not None:
        out.append(tail)
    return out


def infer_local(records: List[PacketRecord]) -> Optional[Set[str]]:
    """Best guess at 'our' address in a capture: the most common destination
    of SYNs, unsolicited-looking UDP and echo requests (i.e. the target)."""
    votes: Counter = Counter()
    for rec in records:
        if rec.proto == "tcp" and rec.flags == "S":
            votes[rec.dst_ip] += 1
        elif rec.proto == "icmp" and rec.is_echo_request:
            votes[rec.dst_ip] += 1
        elif rec.proto == "udp":
            votes[rec.dst_ip] += 1
    if not votes:
        return None
    return {votes.most_common(1)[0][0]}
