"""Command-line entry point.

    flood-detector demo       simulated attacks, no root, no network (safe)
    flood-detector simulate   export the simulated scenario to a .pcap file
    flood-detector replay     analyse a .pcap/.pcapng capture (e.g. Wireshark)
    flood-detector monitor    watch a real network interface (needs root)

(`syn-flood-detector` is kept as an alias of `flood-detector`.)

Every command runs the same pipeline:
    packets -> FloodDetector -> (print, JSONL log, alerts, mitigation) -> report
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Deque, List, Optional, Set

from .alerts import AlertHub, ConsoleNotifier, JsonlLogger, TelegramNotifier, signals_from_window
from .detector import DetectorConfig
from .protocols import (ATTACK_KINDS, ATTACK_LABELS, FloodConfig, FloodDetector,
                        TrafficWindow, infer_local)
from .report import TrafficTotals, build_json_log, build_markdown_report
from .responder import DryRunResponder, LiveResponder, current_os
from .simulator import ALL_ATTACKS, MultiScenarioConfig, generate_records

# A long-running monitor closes a window every few seconds forever; the report
# keeps only the most recent ones (the JSON Lines log keeps everything).
MAX_REPORT_WINDOWS = 2000
PROG = "flood-detector"


# --------------------------------------------------------------------------- #
# Shared pipeline
# --------------------------------------------------------------------------- #
@dataclass
class Pipeline:
    """Everything that happens after a detection window closes."""

    service: str
    responder: object
    alerts: AlertHub
    jsonl: Optional[JsonlLogger] = None
    console: Optional[object] = None          # console.ConsoleSender
    pace: float = 0.0                         # demo: pause per window (live dashboards)
    quiet: bool = False
    windows: Deque[TrafficWindow] = field(
        default_factory=lambda: deque(maxlen=MAX_REPORT_WINDOWS))
    totals: TrafficTotals = field(default_factory=TrafficTotals)
    total_windows: int = 0

    def handle(self, w: TrafficWindow) -> None:
        self.windows.append(w)
        self.total_windows += 1
        self.totals.add(w)
        if not self.quiet:
            print(format_window(w), flush=True)
        if self.jsonl is not None and not w.is_idle:
            self.jsonl.log_window(w)
        if w.attacks:
            signals = signals_from_window(w)
            for kind in w.attacks:
                self.responder.mitigate(signals[kind])
        self.alerts.process(w)
        if self.console is not None:
            self.console.status(w)
            if self.pace:
                time.sleep(self.pace)

    def close(self) -> None:
        # flush background senders (Sentinel Console, Telegram queue)
        for n in getattr(self.alerts, "notifiers", []):
            close = getattr(n, "close", None)
            if close is not None:
                close()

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
                                  total_windows=self.total_windows, totals=self.totals),
            encoding="utf-8",
        )
        n_attack = sum(1 for w in windows if w.is_attack)
        print(f"\nAnalysed {self.total_windows} window(s): {n_attack} with an attack, "
              f"{len(self.responder.actions)} mitigation action(s), "
              f"{len(self.alerts.incidents)} alert(s).")
        print(f"Reports written to:\n  {json_path}\n  {md_path}")


def _rate(value: float) -> str:
    return f"{value:5.0f}/s"


def format_window(w: TrafficWindow) -> str:
    """One console line per window."""
    if w.is_idle:
        return "  [idle  ] no inbound traffic"
    tag = "ATTACK" if w.is_attack else "clean "
    syn_ratio = f"{w.syn.half_open_ratio:4.0%}" if w.syn.ratio_valid else "   –"
    udp_ratio = f"{w.udp.unsolicited_ratio:4.0%}" if w.udp.ratio_valid else "   –"
    kbps = w.overview.total_in_bytes / w.span / 1000
    line = (f"  [{tag}] SYN {_rate(w.syn.syn_rate)} half-open {syn_ratio} | "
            f"UDP {_rate(w.udp.rate)} unsolicited {udp_ratio} | "
            f"ICMP {_rate(w.icmp.rate)} | in {kbps:6.0f} KB/s")
    if w.attacks:
        line += "  <- " + ", ".join(ATTACK_LABELS[k] for k in w.attacks)
    return line


def _flood_config(args) -> FloodConfig:
    return FloodConfig(
        window_seconds=args.window,
        syn=DetectorConfig(
            window_seconds=args.window,
            syn_rate_threshold=args.rate_threshold,
            half_open_threshold=args.half_open_threshold,
        ),
        udp_rate_threshold=args.udp_threshold,
        icmp_rate_threshold=args.icmp_threshold,
        amp_bytes_threshold=args.amp_threshold * 1000,
        port=getattr(args, "port", None) if args.command in ("replay", "monitor") else None,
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
    console = None
    if getattr(args, "console", None):
        from .console import ConsoleSender
        key = args.console_key or os.environ.get("SENTINEL_KEY", "")
        console = ConsoleSender(args.console, key)
        notifiers.append(console)
        print(f"Sending alerts and live metrics to Sentinel Console: {console.url}")

    print(f"Platform: {os_name}  (mitigation mode: "
          f"{'LIVE' if getattr(args, 'live_mitigate', False) else 'dry-run'})")
    return Pipeline(
        service=service,
        responder=responder,
        alerts=AlertHub(service=service, notifiers=notifiers),
        jsonl=jsonl,
        console=console,
        pace=getattr(args, "pace", 0.0) or 0.0,
    )


def _run_records(args, records, local: Optional[Set[str]], service: str,
                 port: Optional[int]) -> int:
    detector = FloodDetector(_flood_config(args), local)
    pipe = _pipeline(args, service, port)
    print(f"Analysing {len(records)} packets (window = {args.window:g}s)\n")
    for rec in records:
        closed = detector.update(rec)
        if closed is not None:
            pipe.handle(closed)
    tail = detector.flush()
    if tail is not None:
        pipe.handle(tail)
    pipe.write_reports(args.out)
    pipe.close()
    return 0


def _parse_list(value: str, allowed, what: str) -> List[str]:
    items = [v.strip().lower() for v in value.split(",") if v.strip()]
    bad = [v for v in items if v not in allowed]
    if bad or not items:
        raise SystemExit(f"[error] unknown {what}: {', '.join(bad) or '(empty)'}; "
                         f"choose from {', '.join(allowed)}")
    return items


def _scenario(args) -> MultiScenarioConfig:
    return MultiScenarioConfig(
        protected_port=args.port if args.port is not None else 80,
        attacks=tuple(_parse_list(args.attacks, ALL_ATTACKS, "attack")),
        attack_seconds=args.attack_seconds,
        syn_per_sec=args.attack_rate,
        syn_sources=args.attack_sources,
        seed=args.seed,
        start_ts=float(int(time.time())),
    )


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def cmd_demo(args) -> int:
    scenario = _scenario(args)
    records = generate_records(scenario)
    service = f"simulated:{scenario.protected_ip}"
    print(f"Simulated attacks: {', '.join(ATTACK_LABELS[a] for a in scenario.attacks)}")
    return _run_records(args, records, {scenario.protected_ip}, service,
                        scenario.protected_port)


def cmd_simulate(args) -> int:
    from .sources import write_pcap

    scenario = _scenario(args)
    records = generate_records(scenario)
    print(f"Writing {len(records)} simulated packets to {args.pcap} "
          f"(this can take ~30 s)...", flush=True)
    count = write_pcap(records, args.pcap)
    print(f"Wrote {count} simulated packets to {args.pcap}")
    print("Open it in Wireshark, or analyse it with:")
    print(f"  {PROG} replay {args.pcap}")
    return 0


def cmd_replay(args) -> int:
    from .sources import pcap_records

    print(f"Reading {args.pcap} ...", flush=True)
    records = pcap_records(args.pcap)
    if args.all_directions:
        local = None
        print("Treating every packet as inbound (--all-directions).")
    elif args.local:
        local = {a.strip() for a in args.local.split(",") if a.strip()}
    else:
        local = infer_local(records)
        if local:
            print(f"Treating {', '.join(sorted(local))} as the monitored machine "
                  f"(most targeted address; change with --local).")
    service = f"pcap:{Path(args.pcap).name}" + (f":{args.port}" if args.port else "")
    return _run_records(args, records, local, service, args.port)


def cmd_monitor(args) -> int:
    from .sources import describe_addresses, live_records, local_addresses

    protocols = _parse_list(args.protocols, ("syn", "udp", "icmp"), "protocol")
    config = _flood_config(args)
    service = f"{args.iface or 'default-iface'}:" + (str(args.port) if args.port else "all-ports")
    pipe = _pipeline(args, service, args.port)

    local: Optional[Set[str]] = None
    if not args.all_directions:
        local = local_addresses(args.iface) or None
        if local is None:
            print("[warn] Couldn't find this machine's IP addresses; treating all "
                  "traffic as inbound.", file=sys.stderr)
    if local:
        print(f"This machine: {describe_addresses(local)}")
        print("Counting inbound traffic only (connections you open yourself are "
              "ignored; --all-directions counts everything).")
    detector = FloodDetector(config, local)
    print(f"Watching: {', '.join(protocols)}{' + all traffic' if args.all_traffic else ''}"
          f" on {service} (window = {args.window:g}s). Press Ctrl+C to stop.\n", flush=True)

    # Packets arrive on the capture thread, clock ticks on a helper thread.
    lock = threading.Lock()

    def on_record(rec) -> None:
        with lock:
            closed = detector.update(rec)
            if closed is not None:
                pipe.handle(closed)

    def on_tick(now: float) -> None:
        with lock:
            closed = detector.tick(now)
            if closed is not None:
                pipe.handle(closed)

    try:
        live_records(iface=args.iface, protocols=protocols, all_traffic=args.all_traffic,
                     port=args.port, duration=args.duration, on_record=on_record,
                     on_tick=on_tick)
    except KeyboardInterrupt:
        print("\nStopping...")
    except PermissionError:
        print(f"[error] Capturing packets needs root/admin rights. "
              f"Try: sudo \"$(which {PROG})\" monitor ...", file=sys.stderr)
        return 1
    with lock:
        tail = detector.flush()
        if tail is not None:
            pipe.handle(tail)
        pipe.write_reports(args.out)
    pipe.close()
    return 0


# --------------------------------------------------------------------------- #
# Argument parsing
# --------------------------------------------------------------------------- #
def _add_detection_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("detection")
    g.add_argument("--window", type=float, default=5.0,
                   help="detection window in seconds (default: 5)")
    g.add_argument("--rate-threshold", type=float, default=150.0,
                   help="SYN flood: SYN/s threshold (default: 150)")
    g.add_argument("--half-open-threshold", type=float, default=0.80,
                   help="SYN flood: half-open ratio threshold, 0-1 (default: 0.80)")
    g.add_argument("--udp-threshold", type=float, default=500.0,
                   help="UDP flood: unsolicited UDP packets/s (default: 500)")
    g.add_argument("--icmp-threshold", type=float, default=100.0,
                   help="ICMP flood: inbound echo requests/s (default: 100)")
    g.add_argument("--amp-threshold", type=float, default=300.0,
                   help="amplification: unsolicited reflector KB/s (default: 300)")
    g.add_argument("--out", default="reports",
                   help="report output directory (default: ./reports)")


def _add_response_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("response")
    g.add_argument("--platform", choices=["linux", "darwin", "windows"], default=None,
                   help="show mitigation rules for another OS (default: this machine)")
    g.add_argument("--live-mitigate", action="store_true",
                   help="apply real firewall rules (opt-in; Linux only; your own host)")
    g.add_argument("--log-file", default=None,
                   help="append windows and alerts as JSON lines (for a SIEM)")
    g.add_argument("--telegram", action="store_true",
                   help="send start/end alerts via Telegram "
                        "(needs FD_TELEGRAM_TOKEN and FD_TELEGRAM_CHAT_ID)")
    g.add_argument("--console", metavar="URL", default=None,
                   help="send alerts + live metrics to Sentinel Console, "
                        "e.g. http://192.168.64.1:8787")
    g.add_argument("--console-key", metavar="KEY", default=None,
                   help="Sentinel Console key (or the SENTINEL_KEY env var)")


def _add_scenario_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("simulated scenario")
    g.add_argument("--attacks", default=",".join(ALL_ATTACKS),
                   help="attacks to simulate, comma-separated: syn,udp,icmp,amp "
                        "(default: all four)")
    g.add_argument("--port", type=int, default=None,
                   help="protected TCP service port (default: 80)")
    g.add_argument("--attack-rate", type=int, default=900,
                   help="SYN flood: SYNs per second (default: 900)")
    g.add_argument("--attack-sources", type=int, default=400,
                   help="SYN flood: attacking source IPs (default: 400)")
    g.add_argument("--attack-seconds", type=int, default=10,
                   help="duration of each attack (default: 10)")
    g.add_argument("--seed", type=int, default=1337,
                   help="random seed for repeatable scenarios")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Flood / DoS detection sensor: TCP SYN, UDP, ICMP and "
                    "DNS/NTP amplification.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run simulated attacks (safe, no root)")
    _add_scenario_args(demo)
    _add_detection_args(demo)
    _add_response_args(demo)
    demo.add_argument("--pace", type=float, default=0.0, metavar="SEC",
                      help="pause between windows, to watch the demo live in the console")
    demo.set_defaults(func=cmd_demo)

    sim = sub.add_parser("simulate", help="export the simulated scenario to .pcap")
    _add_scenario_args(sim)
    sim.add_argument("--pcap", default="simulated_attack.pcap",
                     help="output file (default: simulated_attack.pcap)")
    sim.set_defaults(func=cmd_simulate)

    rep = sub.add_parser("replay", help="analyse a .pcap / .pcapng capture file")
    rep.add_argument("pcap", help="path to the capture file")
    rep.add_argument("--port", type=int, default=None,
                     help="SYN detection: only this service port")
    rep.add_argument("--local", default=None,
                     help="comma-separated IPs of the monitored machine "
                          "(default: guessed from the capture)")
    rep.add_argument("--all-directions", action="store_true",
                     help="treat every packet as inbound")
    _add_detection_args(rep)
    _add_response_args(rep)
    rep.set_defaults(func=cmd_replay)

    mon = sub.add_parser("monitor", help="watch a live network interface (root)")
    mon.add_argument("--iface", default=None,
                     help="interface to sniff, e.g. eth0 / en0 (default: system default)")
    mon.add_argument("--port", type=int, default=None,
                     help="SYN detection: only this service port (default: all)")
    mon.add_argument("--duration", type=float, default=None,
                     help="stop after N seconds (default: run until Ctrl+C)")
    mon.add_argument("--protocols", default="syn,udp,icmp",
                     help="what to capture: syn,udp,icmp (default: all three)")
    mon.add_argument("--all-traffic", action="store_true",
                     help="capture every packet for a complete in/out overview "
                          "(more CPU)")
    mon.add_argument("--all-directions", action="store_true",
                     help="also count traffic this machine starts itself "
                          "(default: inbound only)")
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
