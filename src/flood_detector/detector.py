"""Sliding-window statistical detection engine.

The core idea of SYN-flood detection, in plain terms:

  * In a healthy TCP handshake every SYN is soon answered by a SYN-ACK.
    So over any window, #SYN and #SYN-ACK stay roughly balanced.
  * A SYN flood sends a storm of bare SYNs the server can never complete,
    so the "half-open ratio" (SYN with no matching SYN-ACK) spikes.
  * A volumetric flood also pushes the raw SYN rate far above the baseline,
    often spread across many spoofed source IPs (high source dispersion).

We combine three signals rather than trusting one, to cut false positives:

  1. syn_rate          - SYNs per second in the current window
  2. half_open_ratio   - 1 - (syn_acks / syns); ~0 healthy, ->1 under attack
  3. unique_sources    - distinct source IPs (dispersion / spoofing hint)

A window is flagged as an attack when the rate AND the half-open ratio both
cross their thresholds. Source count is reported as context, not a trigger,
because a single-source flood is just as real as a distributed one.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional

from .events import PacketEvent


@dataclass(frozen=True)
class WindowStats:
    """Metrics computed over one sliding window, plus the verdict."""

    window_start: float
    window_end: float
    syn_count: int
    syn_ack_count: int
    syn_rate: float
    half_open_ratio: float
    unique_sources: int
    top_source: Optional[str]
    top_source_share: float
    is_attack: bool
    # False when the window had too few SYNs to judge the half-open ratio;
    # displays show "-" instead of a misleading 0%.
    ratio_valid: bool = True


@dataclass
class DetectorConfig:
    """Tunable thresholds. Defaults suit a small lab service."""

    window_seconds: float = 5.0
    # Trigger thresholds (both must be exceeded to flag an attack).
    syn_rate_threshold: float = 150.0      # SYNs/sec above baseline noise
    half_open_threshold: float = 0.80      # >=80% of SYNs never completed
    # A window must contain at least this many SYNs before we judge the ratio,
    # so a quiet window with 2 SYNs and 0 SYN-ACKs is never called an attack.
    min_syns_for_ratio: int = 20


@dataclass
class SynFloodDetector:
    """Feed it PacketEvents in time order; it yields a verdict per window."""

    config: DetectorConfig = field(default_factory=DetectorConfig)
    _buffer: Deque[PacketEvent] = field(default_factory=deque, init=False)
    _last_end: Optional[float] = field(default=None, init=False)

    def update(self, event: PacketEvent) -> Optional[WindowStats]:
        """Add one event. Returns WindowStats when a window closes, else None.

        A window 'closes' once the incoming event is more than window_seconds
        ahead of the oldest buffered event. This makes the detector driven by
        packet timestamps, so it behaves identically live or replayed.
        """
        self._buffer.append(event)
        oldest = self._buffer[0]
        if event.ts - oldest.ts < self.config.window_seconds:
            return None
        return self._close_window(window_end=event.ts)

    def tick(self, now: float) -> Optional[WindowStats]:
        """Close a window on the clock instead of on a packet (live mode).

        Packet-driven windows never close while the line is quiet, so a live
        sensor would print nothing for minutes. tick() is called about once a
        second with the current time: it closes the open window once it is
        window_seconds old, or emits an empty "idle" window if no packet
        arrived at all during the last window_seconds.
        """
        size = self.config.window_seconds
        if self._buffer:
            if now - self._buffer[0].ts >= size:
                return self._close_window(window_end=now)
            return None
        if self._last_end is None:
            # First tick: start the clock now, don't report time we never watched.
            self._last_end = now
            return None
        if now - self._last_end >= size:
            return self._close_window(window_end=now, window_start=self._last_end)
        return None

    def flush(self) -> Optional[WindowStats]:
        """Close whatever remains in the buffer (call once at end of stream)."""
        if not self._buffer:
            return None
        return self._close_window(window_end=self._buffer[-1].ts)

    def _close_window(self, window_end: float,
                      window_start: Optional[float] = None) -> WindowStats:
        events = list(self._buffer)
        self._buffer.clear()
        self._last_end = window_end
        if window_start is None:
            window_start = events[0].ts
        return compute_syn_window(events, window_start, window_end, self.config)


def compute_syn_window(events: List[PacketEvent], window_start: float,
                       window_end: float, config: DetectorConfig) -> WindowStats:
    """The SYN-flood verdict for one window of handshake packets.

    Shared by SynFloodDetector and the multi-protocol FloodDetector, so both
    judge SYN floods with exactly the same logic.
    """
    span = max(window_end - window_start, 1e-9)

    syns = [e for e in events if e.is_syn]
    syn_acks = [e for e in events if e.is_syn_ack]
    syn_count = len(syns)
    syn_ack_count = len(syn_acks)

    syn_rate = syn_count / span
    ratio_valid = syn_count >= config.min_syns_for_ratio
    if ratio_valid:
        half_open_ratio = 1.0 - min(syn_ack_count / syn_count, 1.0)
    else:
        half_open_ratio = 0.0

    source_counts: Dict[str, int] = {}
    for e in syns:
        source_counts[e.src_ip] = source_counts.get(e.src_ip, 0) + 1
    if source_counts:
        top_source, top_hits = max(source_counts.items(), key=lambda kv: kv[1])
        top_source_share = top_hits / syn_count
    else:
        top_source, top_source_share = None, 0.0

    is_attack = (
        syn_rate >= config.syn_rate_threshold
        and half_open_ratio >= config.half_open_threshold
        and syn_count >= config.min_syns_for_ratio
    )

    return WindowStats(
        window_start=window_start,
        window_end=window_end,
        syn_count=syn_count,
        syn_ack_count=syn_ack_count,
        syn_rate=syn_rate,
        half_open_ratio=half_open_ratio,
        unique_sources=len(source_counts),
        top_source=top_source,
        top_source_share=top_source_share,
        is_attack=is_attack,
        ratio_valid=ratio_valid,
    )


def run_stream(detector: SynFloodDetector, events: List[PacketEvent]) -> List[WindowStats]:
    """Convenience: push a full list of events through, return all windows."""
    windows: List[WindowStats] = []
    for event in events:
        closed = detector.update(event)
        if closed is not None:
            windows.append(closed)
    tail = detector.flush()
    if tail is not None:
        windows.append(tail)
    return windows
