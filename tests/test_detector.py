"""Unit tests for the detection engine.

These lock in the two behaviours that matter most for a portfolio reviewer:
clean traffic is never flagged, and a flood is reliably flagged.
"""

from __future__ import annotations

from syn_flood_detector.detector import DetectorConfig, SynFloodDetector, run_stream
from syn_flood_detector.events import PacketEvent
from syn_flood_detector.simulator import ScenarioConfig, generate


def _clean_traffic(seconds: int, rate: int):
    events = []
    t = 0.0
    for _ in range(seconds):
        for i in range(rate):
            ts = t + i / rate
            src = f"10.0.11.{i % 200 + 2}"
            events.append(PacketEvent(ts, src, "10.0.0.10", 80, "S"))
            events.append(PacketEvent(ts + 0.002, "10.0.0.10", src, 80, "SA"))
        t += 1.0
    return events


def test_clean_traffic_is_not_flagged():
    events = _clean_traffic(seconds=15, rate=25)
    windows = run_stream(SynFloodDetector(), events)
    assert windows, "expected at least one closed window"
    assert not any(w.is_attack for w in windows)


def test_flood_is_flagged():
    events = generate(ScenarioConfig(seed=7))
    windows = run_stream(SynFloodDetector(), events)
    attack_windows = [w for w in windows if w.is_attack]
    assert attack_windows, "flood phase should produce attack windows"
    # The worst window should show a very high half-open ratio.
    assert max(w.half_open_ratio for w in attack_windows) > 0.9


def test_min_syns_guard_prevents_false_positive_on_tiny_window():
    # 5 bare SYNs, no SYN-ACKs: ratio would be 1.0 but volume is trivial.
    cfg = DetectorConfig(window_seconds=5.0, min_syns_for_ratio=20)
    det = SynFloodDetector(cfg)
    events = [PacketEvent(i * 0.5, f"10.0.11.{i}", "10.0.0.10", 80, "S")
              for i in range(5)]
    events.append(PacketEvent(6.0, "10.0.11.99", "10.0.0.10", 80, "S"))
    windows = run_stream(det, events)
    assert not any(w.is_attack for w in windows)


def test_detector_is_timestamp_driven_not_wallclock():
    # Two runs with identical events must give identical verdicts.
    events = generate(ScenarioConfig(seed=42))
    a = run_stream(SynFloodDetector(), events)
    b = run_stream(SynFloodDetector(), events)
    assert [w.is_attack for w in a] == [w.is_attack for w in b]
