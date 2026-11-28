"""Command-line entry point.

    syn-flood-detector demo       simulated attack, no root, no network (safe)
    syn-flood-detector simulate   export the simulated scenario to a .pcap file
    syn-flood-detector replay     analyse a .pcap/.pcapng capture (e.g. Wireshark)
    syn-flood-detector monitor    watch a real network interface (needs root)

Every command runs the same pipeline:
    events -> detector -> (print, JSONL log, alerts, mitigation) -> report
"""

from __future__ import annotations

import argparse
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Deque, Optional

from .alerts import AlertManager, ConsoleNotifier, JsonlLogger, TelegramNotifier
from .detector import DetectorConfig, SynFloodDetector, WindowStats
from .report import build_json_log, build_markdown_report
from .responder import DryRunResponder, LiveResponder, current_os
from .simulator import ScenarioConfig, generate


# --------------------------------------------------------------------------- #
# Shared pipeline
# --------------------------------------------------------------------------- #
# A long-running monitor closes a window every few seconds forever; the report
# keeps only the most recent ones (the JSON Lines log keeps everything).
MAX_REPORT_WINDOWS = 2000


@dataclass
class Pipeline:
    """Everything that happens after a detection window closes."""

    service: str
    responder: object
    alerts: AlertManager
    jsonl: Optional[JsonlLogger] = None
    quiet: bool = False
    windows: Deque[WindowStats] = field(
        default_factory=lambda: deque(maxlen=MAX_REPORT_WINDOWS))
    total_windows: int = 0

    def handle(self, w: WindowStats) -> None:
        self.windows.append(w)
        self.total_windows += 1
        idle = w.syn_count == 0 and not w.is_attack
        if not self.quiet:
            if idle:
                print("  [idle  ]       0 SYN/s  no connection attempts seen",
                      flush=True)
            else:
                tag = "ATTACK" if w.is_attack else "clean "
                bar = "#" * min(int(w.syn_rate / 20), 50)
                ratio = f"{w.half_open_ratio:4.0%}" if w.ratio_valid else "   –"
                print(f"  [{tag}] {w.syn_rate:7.0f} SYN/s  "
                      f"half-open {ratio}  "
                      f"src {w.unique_sources:4d}  {bar}", flush=True)
        if self.jsonl is not None and not idle:
            self.jsonl.log_window(w)
        if w.is_attack:
            self.responder.mitigate(w)
        self.alerts.process(w)

    def write_reports(self, out: str) -> None:
        out_dir = Path(out)
        out_dir.mkdir(parents=True, exist_ok=True)
        json_path = out_dir / "incident.json"
        md_path = out_dir / "incident_report.md"
        windows = list(self.windows)
        json_path.write_text(build_json_log(windows, self.responder.actions),
                             encoding="utf-8")
        md_path.write_text(
            build_markdown_report(windows, self.responder.actions, self.service,
                                  total_windows=self.total_windows),
            encoding="utf-8",
        )
        n_attack = sum(1 for w in windows if w.is_attack)
        print(f"\nAnalysed {self.total_windows} window(s): {n_attack} attack window(s), "
              f"{len(self.responder.actions)} mitigation action(s), "
              f"{len(self.alerts.incidents)} incident(s).")
        print(f"Reports written to:\n  {json_path}\n  {md_path}")


def _detector(args) -> SynFloodDetector:
    return SynFloodDetector(
        DetectorConfig(
            window_seconds=args.window,
            syn_rate_threshold=args.rate_threshold,
            half_open_threshold=args.half_open_threshold,
        )
    )


def _pipeline(args, service: str, port: Optional[int]) -> Pipeline:
    os_name = getattr(args, "platform", None) or current_os()
    if getattr(args, "live_mitigate", False):
        try:
            responder = LiveResponder(port=port, os_name=os_name)
        except RuntimeError as exc:
            print(f"[error] {exc}", file=sys.stderr)
            raise SystemExit(2)
        print(f"[!] LIVE mitigation on '{os_name}': firewall rules WILL be applied.",
              file=sys.stderr)
    else:
        responder = DryRunResponder(port=port, os_name=os_name)

    notifiers = [ConsoleNotifier()]
    jsonl = JsonlLogger(args.log_file) if getattr(args, "log_file", None) else None
    if jsonl is not None:
        notifiers.append(jsonl)
    if getattr(args, "telegram", False):
        try:
            notifiers.append(TelegramNotifier.from_env())
        except ValueError as exc:
            print(f"[error] {exc}", file=sys.stderr)
            raise SystemExit(2)

    print(f"Platform: {os_name}  (mitigation mode: "
          f"{'LIVE' if getattr(args, 'live_mitigate', False) else 'dry-run'})")
    return Pipeline(
        service=service,
        responder=responder,
        alerts=AlertManager(service=service, notifiers=notifiers),
        jsonl=jsonl,
    )


def _run_events(args, events, service: str, port: Optional[int]) -> int:
    detector = _detector(args)
    pipe = _pipeline(args, service, port)
    print(f"Analysing {len(events)} packet events (window = {args.window:g}s)\n")
    for ev in events:
        closed = detector.update(ev)
        if closed is not None:
            pipe.handle(closed)
    tail = detector.flush()
    if tail is not None:
        pipe.handle(tail)
    pipe.write_reports(args.out)
    return 0


def _scenario(args) -> ScenarioConfig:
    return ScenarioConfig(
        protected_port=args.port if args.port is not None else 80,
        attack_syn_per_sec=args.attack_rate,
        attack_sources=args.attack_sources,
        attack_seconds=args.attack_seconds,
        seed=args.seed,
        start_ts=float(int(time.time())),
    )


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def cmd_demo(args) -> int:
    scenario = _scenario(args)
    events = generate(scenario)
    service = f"{scenario.protected_ip}:{scenario.protected_port}"
    return _run_events(args, events, service, scenario.protected_port)


def cmd_simulate(args) -> int:
    from .sources import write_pcap

    scenario = _scenario(args)
    events = generate(scenario)
    count = write_pcap(events, args.pcap)
    print(f"Wrote {count} simulated packets to {args.pcap}")
    print("Open it in Wireshark, or analyse it with:")
    print(f"  syn-flood-detector replay {args.pcap}")
    return 0


def cmd_replay(args) -> int:
    from .sources import pcap_events

    events = pcap_events(args.pcap, port=args.port)
    service = f"pcap:{Path(args.pcap).name}" + (f":{args.port}" if args.port else "")
    return _run_events(args, events, service, args.port)


def cmd_monitor(args) -> int:
    from .sources import is_inbound, live_events, local_addresses

    detector = _detector(args)
    service = f"{args.iface or 'default-iface'}:" + (str(args.port) if args.port else "all-ports")
    pipe = _pipeline(args, service, args.port)

    local = set()
    if not args.all_directions:
        local = local_addresses(args.iface)
        if not local:
            print("[warn] Couldn't find this machine's IP addresses; counting "
                  "handshakes in both directions.", file=sys.stderr)
    if local:
        shown = sorted(local, key=lambda a: (":" in a, a))
        extra = f" (+{len(shown) - 3} more)" if len(shown) > 3 else ""
        print(f"Counting inbound connection attempts to: {', '.join(shown[:3])}{extra}")
    else:
        print("Counting handshakes in both directions (--all-directions).")
    print(f"Monitoring {service} (window = {args.window:g}s). Press Ctrl+C to stop.\n",
          flush=True)

    # Packets arrive on the capture thread, clock ticks on a helper thread.
    lock = threading.Lock()

    def on_event(ev) -> None:
        if local and not is_inbound(ev, local):
            return
        with lock:
            closed = detector.update(ev)
            if closed is not None:
                pipe.handle(closed)

    def on_tick(now: float) -> None:
        with lock:
            closed = detector.tick(now)
            if closed is not None:
                pipe.handle(closed)

    try:
        live_events(iface=args.iface, port=args.port, duration=args.duration,
                    on_event=on_event, on_tick=on_tick)
    except KeyboardInterrupt:
        print("\nStopping...")
    except PermissionError:
        print("[error] Capturing packets needs root/admin rights. "
              "Try: sudo syn-flood-detector monitor ...", file=sys.stderr)
        return 1
    with lock:
        tail = detector.flush()
        if tail is not None:
            pipe.handle(tail)
        pipe.write_reports(args.out)
    return 0


# --------------------------------------------------------------------------- #
# Argument parsing
# --------------------------------------------------------------------------- #
def _add_detection_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--window", type=float, default=5.0,
                   help="detection window in seconds (default: 5)")
    p.add_argument("--rate-threshold", type=float, default=150.0,
                   help="SYN/s attack threshold (default: 150)")
    p.add_argument("--half-open-threshold", type=float, default=0.80,
                   help="half-open ratio threshold, 0-1 (default: 0.80)")
    p.add_argument("--out", default="reports",
                   help="report output directory (default: ./reports)")


def _add_response_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--platform", choices=["linux", "darwin", "windows"], default=None,
                   help="show mitigation rules for another OS (default: this machine)")
    p.add_argument("--live-mitigate", action="store_true",
                   help="apply real firewall rules (opt-in; Linux only; your own host)")
    p.add_argument("--log-file", default=None,
                   help="append windows and incidents as JSON lines (for a SIEM)")
    p.add_argument("--telegram", action="store_true",
                   help="send start/end alerts via Telegram "
                        "(needs SFD_TELEGRAM_TOKEN and SFD_TELEGRAM_CHAT_ID)")


def _add_scenario_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--port", type=int, default=None,
                   help="protected service port (default: 80)")
    p.add_argument("--attack-rate", type=int, default=900,
                   help="simulated attack SYNs per second (default: 900)")
    p.add_argument("--attack-sources", type=int, default=400,
                   help="simulated attacking source IPs (default: 400)")
    p.add_argument("--attack-seconds", type=int, default=20,
                   help="simulated attack duration (default: 20)")
    p.add_argument("--seed", type=int, default=1337,
                   help="random seed for repeatable scenarios")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="syn-flood-detector",
        description="SYN-flood / volumetric DoS detection sensor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run a simulated attack (safe, no root)")
    _add_scenario_args(demo)
    _add_detection_args(demo)
    _add_response_args(demo)
    demo.set_defaults(func=cmd_demo)

    sim = sub.add_parser("simulate", help="export the simulated scenario to .pcap")
    _add_scenario_args(sim)
    sim.add_argument("--pcap", default="simulated_attack.pcap",
                     help="output file (default: simulated_attack.pcap)")
    sim.set_defaults(func=cmd_simulate)

    rep = sub.add_parser("replay", help="analyse a .pcap / .pcapng capture file")
    rep.add_argument("pcap", help="path to the capture file")
    rep.add_argument("--port", type=int, default=None,
                     help="only analyse this service port")
    _add_detection_args(rep)
    _add_response_args(rep)
    rep.set_defaults(func=cmd_replay)

    mon = sub.add_parser("monitor", help="watch a live network interface (root)")
    mon.add_argument("--iface", default=None,
                     help="interface to sniff, e.g. eth0 / en0 (default: system default)")
    mon.add_argument("--port", type=int, default=None,
                     help="only watch this service port (default: all ports)")
    mon.add_argument("--duration", type=float, default=None,
                     help="stop after N seconds (default: run until Ctrl+C)")
    mon.add_argument("--all-directions", action="store_true",
                     help="also count connections this machine opens itself "
                          "(default: only inbound attempts to this machine)")
    _add_detection_args(mon)
    _add_response_args(mon)
    mon.set_defaults(func=cmd_monitor)
    return parser


def _safe_console() -> None:
    """Never crash on a console that can't show emoji (e.g. Windows cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None) -> int:
    _safe_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
