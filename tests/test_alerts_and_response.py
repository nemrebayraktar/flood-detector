"""Tests for alerting, mitigation rules, pcap round-trip and the CLI."""

from __future__ import annotations

import json

import pytest

from flood_detector.alerts import AlertManager, JsonlLogger, TelegramNotifier
from flood_detector.cli import main
from flood_detector.detector import SynFloodDetector, WindowStats, run_stream
from flood_detector.responder import LINUX_SETUP, LiveResponder, build_rule
from flood_detector.simulator import ScenarioConfig, generate


def _window(attack: bool, start: float, rate: float = 900.0) -> WindowStats:
    return WindowStats(
        window_start=start, window_end=start + 5, syn_count=int(rate * 5),
        syn_ack_count=10, syn_rate=rate, half_open_ratio=0.98 if attack else 0.01,
        unique_sources=400 if attack else 50, top_source="185.1.2.3",
        top_source_share=0.01, is_attack=attack,
    )


class _Collector:
    def __init__(self):
        self.got = []

    def notify(self, incident):
        self.got.append(incident)


# ------------------------------------------------------------------ alerts --
def test_alerts_fire_only_on_start_and_end():
    sink = _Collector()
    mgr = AlertManager(service="test:80", notifiers=[sink], host="h")
    pattern = [False, True, True, True, False, False]
    for i, attack in enumerate(pattern):
        mgr.process(_window(attack, start=i * 5, rate=900 + i))
    kinds = [inc.kind for inc in sink.got]
    assert kinds == ["attack_started", "attack_ended"]
    ended = sink.got[1]
    assert ended.duration_s == 15
    assert ended.peak_rate == 903


def test_jsonl_logger_writes_one_json_object_per_line(tmp_path):
    log = JsonlLogger(str(tmp_path / "logs" / "events.jsonl"))
    mgr = AlertManager(service="s", notifiers=[log], host="h")
    for i, attack in enumerate([False, True, False]):
        w = _window(attack, start=i * 5)
        log.log_window(w)
        mgr.process(w)
    lines = (tmp_path / "logs" / "events.jsonl").read_text().splitlines()
    records = [json.loads(line) for line in lines]
    assert [r["type"] for r in records].count("window") == 3
    assert [r.get("kind") for r in records if r["type"] == "incident"] == [
        "attack_started", "attack_ended"]


def test_telegram_needs_env(monkeypatch):
    for name in ("FD_TELEGRAM_TOKEN", "FD_TELEGRAM_CHAT_ID",
                 "SFD_TELEGRAM_TOKEN", "SFD_TELEGRAM_CHAT_ID"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ValueError):
        TelegramNotifier.from_env()


def test_telegram_failure_never_raises(capsys):
    mgr_sink = TelegramNotifier(token="x", chat_id="y", timeout=0.5,
                                api_base="http://127.0.0.1:9")  # closed port
    mgr = AlertManager(service="s", notifiers=[mgr_sink], host="h")
    mgr.process(_window(True, 0))  # must not raise, must not wait for the network
    mgr_sink.close(timeout=3)
    assert "Telegram alert failed" in capsys.readouterr().err
    assert mgr_sink.queued == 1     # kept for later, not lost


def test_telegram_queue_delivers_when_back_online():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    sink = TelegramNotifier(token="x", chat_id="y", timeout=0.5, api_base="http://127.0.0.1:9")
    mgr = AlertManager(service="s", notifiers=[sink], host="h")
    mgr.process(_window(True, 0))
    import time
    time.sleep(0.5)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sink.api_base = f"http://127.0.0.1:{srv.server_address[1]}"
    sink._wake.set()
    for _ in range(50):
        if got:
            break
        time.sleep(0.1)
    srv.shutdown()
    assert got and sink.queued == 0


# --------------------------------------------------------------- mitigation --
@pytest.mark.parametrize("os_name, needle", [
    ("linux", "nft add rule inet flood_detector input tcp dport 80"),
    ("darwin", "max-src-conn-rate 100/1, overload <fd_abusers>"),
    ("windows", "-RemoteAddress 185.1.2.3"),
])
def test_rules_per_os(os_name, needle):
    assert needle in build_rule(os_name, 80, "100/second", "185.1.2.3")


def test_rules_without_port_cover_all_tcp():
    assert "meta l4proto tcp" in build_rule("linux", None, "100/second", None)
    assert "to port" not in build_rule("darwin", None, "100/second", None)
    assert "-LocalPort" not in build_rule("windows", None, "100/second", "1.2.3.4")


def test_live_responder_sets_up_table_once_and_dedups():
    calls = []
    resp = LiveResponder(port=80, os_name="linux", runner=calls.append)
    first = resp.mitigate(_window(True, 0))
    second = resp.mitigate(_window(True, 5))
    assert first.applied and not second.applied
    assert len(calls) == len(LINUX_SETUP) + 1  # setup commands + one rule


def test_live_responder_refuses_non_linux():
    with pytest.raises(RuntimeError):
        LiveResponder(os_name="darwin", runner=lambda argv: None)


# -------------------------------------------------------------- pcap + cli --
def test_pcap_round_trip_gives_same_verdicts(tmp_path):
    pytest.importorskip("scapy")
    from flood_detector.sources import pcap_events, write_pcap

    events = generate(ScenarioConfig(seed=3))
    path = str(tmp_path / "sim.pcap")
    write_pcap(events, path)
    replayed = pcap_events(path)
    assert len(replayed) == len(events)
    a = run_stream(SynFloodDetector(), events)
    b = run_stream(SynFloodDetector(), replayed)
    assert [w.is_attack for w in a] == [w.is_attack for w in b]


def test_cli_demo_writes_reports(tmp_path, capsys):
    out = tmp_path / "reports"
    log = tmp_path / "events.jsonl"
    assert main(["demo", "--out", str(out), "--log-file", str(log)]) == 0
    assert (out / "incident_report.md").exists()
    assert "attack_started" in log.read_text()
    assert "SYN flood detected" in capsys.readouterr().out


def test_cli_low_and_slow_attack_is_missed_by_default(tmp_path):
    out = tmp_path / "r"
    main(["demo", "--attacks", "syn", "--attack-rate", "120", "--out", str(out)])
    report = json.loads((out / "incident.json").read_text())
    assert not any(w["is_attack"] for w in report["windows"])
