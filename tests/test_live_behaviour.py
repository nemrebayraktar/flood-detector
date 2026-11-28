"""Behaviour that came out of testing on a real laptop.

  * windows must close on the clock while the line is quiet (idle windows)
  * a window with too few SYNs must not claim a 0% half-open ratio
  * on a workstation only INBOUND handshakes count, not the machine's browsing
  * human-facing times are local time and say their UTC offset
"""

from __future__ import annotations

import re

from syn_flood_detector.detector import DetectorConfig, SynFloodDetector
from syn_flood_detector.events import PacketEvent
from syn_flood_detector.report import build_markdown_report
from syn_flood_detector.sources import is_inbound
from syn_flood_detector.timeutil import utc_offset

ME = "192.168.1.20"


def test_tick_emits_idle_window_when_nothing_arrives():
    det = SynFloodDetector(DetectorConfig(window_seconds=5))
    assert det.tick(1000.0) is None          # first tick only starts the clock
    assert det.tick(1003.0) is None
    w = det.tick(1006.0)
    assert w is not None and w.syn_count == 0 and not w.is_attack


def test_tick_closes_an_open_window_on_the_clock():
    det = SynFloodDetector(DetectorConfig(window_seconds=5))
    assert det.update(PacketEvent(100.0, "10.0.0.5", ME, 80, "S")) is None
    assert det.tick(102.0) is None           # window still open
    w = det.tick(105.5)                      # 5.5 s after the first packet
    assert w is not None and w.syn_count == 1


def test_idle_windows_are_contiguous():
    det = SynFloodDetector(DetectorConfig(window_seconds=5))
    det.tick(1000.0)
    first = det.tick(1005.0)
    second = det.tick(1010.0)
    assert first is not None and second is not None
    assert second.window_start == first.window_end


def test_small_windows_mark_ratio_as_not_judged():
    det = SynFloodDetector(DetectorConfig(window_seconds=5, min_syns_for_ratio=20))
    for i in range(5):
        det.update(PacketEvent(i * 0.5, "10.0.0.5", ME, 80, "S"))
    w = det.flush()
    assert w is not None and not w.ratio_valid


def test_report_shows_dash_for_unjudged_ratio_and_idle_verdict():
    det = SynFloodDetector(DetectorConfig(window_seconds=5))
    det.update(PacketEvent(1000.0, "10.0.0.5", ME, 80, "S"))
    small = det.flush()              # closes at t=1000, starts the clock
    idle = det.tick(1010.0)
    report = build_markdown_report([small, idle], [], "test")
    assert "| – |" in report
    assert "idle" in report


def test_inbound_filter_ignores_this_machines_own_connections():
    local = {ME}
    outbound_syn = PacketEvent(1.0, ME, "140.82.121.4", 443, "S")
    reply_to_us = PacketEvent(1.1, "140.82.121.4", ME, 443, "SA")
    inbound_syn = PacketEvent(2.0, "192.168.1.50", ME, 22, "S")
    our_answer = PacketEvent(2.1, ME, "192.168.1.50", 22, "SA")
    assert not is_inbound(outbound_syn, local)
    assert not is_inbound(reply_to_us, local)
    assert is_inbound(inbound_syn, local)
    assert is_inbound(our_answer, local)


def test_times_carry_a_utc_offset_label():
    label = utc_offset(1_764_350_000.0)
    assert re.fullmatch(r"UTC([+-]\d\d:\d\d)?", label)
