"""Command-line entry point.

    syn-flood-detector demo         run the built-in lab scenario, write reports
    syn-flood-detector demo --live-mitigate   additionally apply real nftables rules

The `demo` command needs no arguments, no root, and no network: it generates
synthetic traffic, runs detection, and writes a JSON log + Markdown report.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .detector import DetectorConfig, SynFloodDetector, run_stream
from .report import build_json_log, build_markdown_report
from .responder import DryRunResponder, LiveResponder, current_os
from .simulator import ScenarioConfig, generate


def cmd_demo(args: argparse.Namespace) -> int:
    scenario = ScenarioConfig()
    events = generate(scenario)

    detector = SynFloodDetector(
        DetectorConfig(
            window_seconds=args.window,
            syn_rate_threshold=args.rate_threshold,
            half_open_threshold=args.half_open_threshold,
        )
    )

    service = f"{scenario.protected_ip}:{scenario.protected_port}"
    os_name = args.platform or current_os()
    if args.live_mitigate:
        responder = LiveResponder(port=scenario.protected_port, os_name=os_name)
        print(f"[!] LIVE mitigation enabled on '{os_name}' — firewall rules "
              f"WILL be applied.", file=sys.stderr)
    else:
        responder = DryRunResponder(port=scenario.protected_port, os_name=os_name)
    print(f"Platform: {os_name}  (mitigation mode: "
          f"{'LIVE' if args.live_mitigate else 'dry-run'})")

    windows = run_stream(detector, events)

    print(f"Analysed {len(events)} packet events across {len(windows)} windows "
          f"(window = {args.window:.0f}s)\n")
    for w in windows:
        tag = "ATTACK" if w.is_attack else "clean "
        bar = "#" * min(int(w.syn_rate / 20), 50)
        print(f"  [{tag}] {w.syn_rate:7.0f} SYN/s  "
              f"half-open {w.half_open_ratio:4.0%}  "
              f"src {w.unique_sources:4d}  {bar}")
        if w.is_attack:
            responder.mitigate(w)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "incident.json"
    md_path = out_dir / "incident_report.md"
    json_path.write_text(build_json_log(windows, responder.actions))
    md_path.write_text(build_markdown_report(windows, responder.actions, service))

    n_attack = sum(1 for w in windows if w.is_attack)
    print(f"\nDetected {n_attack} attack window(s); "
          f"{len(responder.actions)} mitigation action(s).")
    print(f"Reports written to:\n  {json_path}\n  {md_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="syn-flood-detector",
        description="SYN-flood / volumetric DoS detection sensor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run the built-in lab scenario")
    demo.add_argument("--window", type=float, default=5.0,
                      help="detection window in seconds (default: 5)")
    demo.add_argument("--rate-threshold", type=float, default=150.0,
                      help="SYN/s attack threshold (default: 150)")
    demo.add_argument("--half-open-threshold", type=float, default=0.80,
                      help="half-open ratio threshold (default: 0.80)")
    demo.add_argument("--out", default="reports",
                      help="output directory (default: ./reports)")
    demo.add_argument("--platform", choices=["linux", "darwin", "windows"],
                      default=None,
                      help="preview mitigation rules for another OS "
                           "(default: auto-detect this machine)")
    demo.add_argument("--live-mitigate", action="store_true",
                      help="apply real firewall rules (opt-in; Linux; lab host only)")
    demo.set_defaults(func=cmd_demo)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
