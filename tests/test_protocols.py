"""Tests for the multi-protocol FloodDetector (v0.3): UDP, ICMP, amplification,
solicited-UDP tracking, direction handling, mitigation rules and alerts."""

from __future__ import annotations

import pytest

from flood_detector.alerts import AlertHub, TelegramNotifier
from flood_detector.events import PacketRecord
from flood_detector.protocols import (FloodConfig, FloodDetector, infer_local,
                                      run_records)
from flood_detector.responder import LINUX_SETUP, LiveResponder, build_rules
from flood_detector.simulator import MultiScenarioConfig, generate_records

ME = "10.0.0.10"


def _windows(records, local=frozenset({ME}), **cfg):
    return run_records(FloodDetector(FloodConfig(**cfg), set(local) if local else None),
                       records)


class _Sink:
    def __init__(self):
        self.got = []

    def notify(self, incident):
        self.got.append(incident)


# ---------------------------------------------------------------- scenario --
def test_every_attack_detected_in_its_own_windows_and_nothing_else():
    cfg = MultiScenarioConfig()
    ws = _windows(generate_records(cfg))
    size = 5.0
    phase_start = {k: cfg.baseline_seconds + i * (cfg.attack_seconds + cfg.quiet_seconds)
                   for i, k in enumerate(cfg.attacks)}
    for w in ws:
        expected = [k for k, start in phase_start.items()
                    if start <= w.window_start < start + cfg.attack_seconds]
        assert w.attacks == expected, (w.window_start, w.attacks, expected)
    assert len(ws) == (cfg.baseline_seconds + len(cfg.attacks)
                       * (cfg.attack_seconds + cfg.quiet_seconds)) / size


def test_busy_background_traffic_is_clean():
    ws = _windows(generate_records(MultiScenarioConfig(attacks=())))
    assert ws and not any(w.is_attack for w in ws)
    assert all(w.udp.rate > 100 for w in ws)          # a busy QUIC stream...
    assert all(w.udp.unsolicited == 0 for w in ws)    # ...that we asked for


# ------------------------------------------------------- solicited tracking --
def _stream(solicited: bool, pps: int = 2000, seconds: int = 10):
    recs = []
    for s in range(seconds):
        if solicited:
            recs.append(PacketRecord(s, "udp", ME, "142.250.1.1", 50000, 443, 80))
        for i in range(pps):
            recs.append(PacketRecord(s + i / pps + 0.001, "udp", "142.250.1.1", ME,
                                     443, 50000, 1250))
    return sorted(recs, key=lambda r: r.ts)


def test_heavy_solicited_udp_is_not_a_flood():
    ws = _windows(_stream(solicited=True))
    assert not any(w.udp.is_attack for w in ws)
    assert max(w.udp.rate for w in ws) > 1500


def test_same_traffic_unsolicited_is_a_flood():
    ws = _windows(_stream(solicited=False))
    assert all(w.udp.is_attack for w in ws)


def test_solicited_window_expires():
    recs = [PacketRecord(0, "udp", ME, "9.9.9.9", 40000, 53, 70),
            PacketRecord(1, "udp", "9.9.9.9", ME, 53, 40000, 300),
            PacketRecord(500, "udp", "9.9.9.9", ME, 53, 40000, 300)]
    det = FloodDetector(FloodConfig(solicited_ttl=120), {ME})
    for r in recs:
        det._add(r)
    flags = [sol for _rec, d, sol in det._items if d == "in"]
    assert flags == [True, False]


# ------------------------------------------------------------ amplification --
def test_dns_answers_to_our_own_queries_are_not_amplification():
    recs = []
    for s in range(10):
        for i in range(300):
            port = 40000 + i
            recs.append(PacketRecord(s + i / 300, "udp", ME, "1.1.1.1", port, 53, 70))
            recs.append(PacketRecord(s + i / 300 + 0.01, "udp", "1.1.1.1", ME, 53,
                                     port, 1400))
    ws = _windows(sorted(recs, key=lambda r: r.ts))
    assert not any(w.amp.is_attack or w.udp.is_attack for w in ws)


def test_amplification_is_not_also_reported_as_udp_flood():
    ws = _windows(generate_records(MultiScenarioConfig(attacks=("amp",))))
    amp = [w for w in ws if w.amp.is_attack]
    assert amp and all(w.attacks == ["amp"] for w in amp)
    assert all(w.amp.top_service in ("DNS", "NTP") for w in amp)


# ------------------------------------------------------------- direction ----
def test_our_own_pings_and_scans_do_not_count():
    recs = [PacketRecord(i / 500, "icmp", ME, "8.8.8.8", size=84, icmp_type=8)
            for i in range(5000)]
    recs += [PacketRecord(i / 500, "udp", ME, "8.8.8.8", 40000, 1000 + i, 60)
             for i in range(5000)]
    ws = _windows(sorted(recs, key=lambda r: r.ts))
    assert not any(w.is_attack for w in ws)
    assert all(w.is_idle for w in ws)


def test_ipv6_ping_flood_is_detected():
    me6 = "2001:db8:1::10"
    recs = [PacketRecord(i / 400, "icmp", f"2001:db8::{i % 50:x}", me6, size=104,
                         icmp_type=128, family=6) for i in range(4000)]
    ws = _windows(recs, local={me6})
    assert ws and all(w.icmp.is_attack for w in ws)


def test_all_directions_mode_counts_everything():
    recs = [PacketRecord(i / 400, "icmp", ME, "8.8.8.8", size=84, icmp_type=8)
            for i in range(4000)]
    ws = _windows(recs, local=None)
    assert ws and all(w.icmp.is_attack for w in ws)


def test_infer_local_picks_the_target():
    recs = generate_records(MultiScenarioConfig(attacks=("udp",)))
    assert infer_local(recs) == {ME}


def test_tick_closes_idle_windows():
    det = FloodDetector(FloodConfig(window_seconds=5), {ME})
    assert det.tick(100.0) is None
    w = det.tick(105.0)
    assert w is not None and w.is_idle and not w.is_attack


# ------------------------------------------------------------- mitigation ---
@pytest.mark.parametrize("os_name, attack, needle", [
    ("linux", "udp", "meta l4proto udp ct state new limit rate over 500/second drop"),
    ("linux", "icmp", "icmp type echo-request limit rate over 20/second drop"),
    ("linux", "amp", "udp sport { 19, 53, 123, 161, 389, 1900, 3702, 11211 } ct state new drop"),
    ("darwin", "udp", "block in quick proto udp from 45.1.2.3"),
    ("darwin", "icmp", "icmp-type echoreq"),
    ("darwin", "amp", "from any port { 19 53 123"),
    ("windows", "udp", "-Protocol UDP -RemoteAddress 45.1.2.3"),
    ("windows", "icmp", "-Protocol ICMPv4 -IcmpType 8"),
])
def test_rules_per_attack_and_os(os_name, attack, needle):
    assert any(needle in cmd for cmd in build_rules(os_name, attack, "45.1.2.3"))


def test_live_responder_applies_multi_rule_attacks_once():
    calls = []
    resp = LiveResponder(port=80, os_name="linux", runner=calls.append)
    ws = _windows(generate_records(MultiScenarioConfig(attacks=("icmp",))))
    from flood_detector.alerts import signals_from_window
    for w in ws:
        if w.icmp.is_attack:
            resp.mitigate(signals_from_window(w)["icmp"])
    assert len(calls) == len(LINUX_SETUP) + 2   # setup + IPv4 and IPv6 rules
    assert sum(a.applied for a in resp.actions) == 1


# ------------------------------------------------------------------ alerts --
def test_alert_hub_names_each_attack_and_fires_start_and_end():
    sink = _Sink()
    hub = AlertHub(service="test", notifiers=[sink], host="h")
    for w in _windows(generate_records(MultiScenarioConfig())):
        hub.process(w)
    got = [(i.attack, i.kind) for i in sink.got]
    for kind in ("syn", "udp", "icmp", "amp"):
        assert got.count((kind, "attack_started")) == 1
        assert got.count((kind, "attack_ended")) == 1
    texts = [i.to_text() for i in sink.got if i.kind == "attack_started"]
    for label in ("SYN flood", "UDP flood", "ICMP flood", "Amplification attack"):
        assert any(label in t for t in texts)


def test_telegram_accepts_new_and_old_env_names(monkeypatch):
    for name in ("FD_TELEGRAM_TOKEN", "FD_TELEGRAM_CHAT_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SFD_TELEGRAM_TOKEN", "old")
    monkeypatch.setenv("SFD_TELEGRAM_CHAT_ID", "1")
    assert TelegramNotifier.from_env().token == "old"
    monkeypatch.setenv("FD_TELEGRAM_TOKEN", "new")
    monkeypatch.setenv("FD_TELEGRAM_CHAT_ID", "2")
    assert TelegramNotifier.from_env().token == "new"


# ------------------------------------------------------------------- pcap ---
def test_multi_protocol_pcap_round_trip(tmp_path):
    pytest.importorskip("scapy")
    from flood_detector.sources import pcap_records, write_pcap

    cfg = MultiScenarioConfig(attack_seconds=5, quiet_seconds=5, baseline_seconds=5)
    recs = generate_records(cfg)
    recs.append(PacketRecord(recs[-1].ts + 0.1, "icmp", "2001:db8::1",
                             "2001:db8::10", size=104, icmp_type=128, family=6))
    path = str(tmp_path / "multi.pcap")
    write_pcap(recs, path)
    back = pcap_records(path)
    assert len(back) == len(recs)
    assert back[-1].family == 6 and back[-1].is_echo_request
    a = _windows(recs)
    b = _windows(back)
    assert [w.attacks for w in a] == [w.attacks for w in b]


def test_loopback_dedupe_drops_only_immediate_copies():
    pytest.importorskip("scapy")
    import scapy.all as s
    from flood_detector.sources import _Dedupe

    d = _Dedupe()
    p1 = s.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / s.IP(src="127.0.0.2", dst="127.0.0.1") / s.UDP(dport=9)
    p1.time = 10.0
    p2 = s.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / s.IP(src="127.0.0.2", dst="127.0.0.1") / s.UDP(dport=9)
    p2.time = 10.001
    p3 = s.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / s.IP(src="127.0.0.2", dst="127.0.0.1") / s.UDP(dport=9)
    p3.time = 11.0
    assert [d.seen(p1), d.seen(p2), d.seen(p3)] == [False, True, False]


def test_ipv4_is_found_even_when_scapy_cannot_report_it(monkeypatch):
    """Regression: on a Mac, scapy listed only IPv6 addresses, so inbound IPv4
    traffic was treated as outbound. The OS routing-table fallback must still
    find the IPv4 address."""
    import flood_detector.sources as src

    class BrokenScapy:
        class conf:
            iface = "en0"
            ifaces = {}

        @staticmethod
        def get_if_addr(_):
            raise OSError("not supported")

        @staticmethod
        def in6_getifaddr():
            return [("2001:db8::1435", 0, "en0"), ("::1", 0, "lo0")]

    monkeypatch.setattr(src, "_scapy", lambda: BrokenScapy)
    monkeypatch.setattr(src, "_socket_addresses", lambda: {"192.168.1.34"})
    addrs = src.local_addresses("en0")
    assert "192.168.1.34" in addrs
    assert src.describe_addresses(addrs).startswith("192.168.1.34")
