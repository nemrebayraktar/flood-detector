"""Reporting: structured JSON event log + a readable Markdown incident report.

The Markdown report is written in an auditor-friendly shape (summary per
attack, timeline, traffic overview, mitigation trail) so the same output
serves a SOC analyst and a portfolio reviewer. Times are the machine's local
time with the UTC offset; the JSON keeps raw epoch seconds.

Both functions accept windows from either engine:
  * protocols.TrafficWindow  (multi-protocol FloodDetector, used by the CLI)
  * detector.WindowStats     (the original SYN-only engine)
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict
from typing import Dict, List, Optional, Sequence

from .detector import WindowStats
from .protocols import ATTACK_KINDS, ATTACK_LABELS, TrafficWindow
from .responder import MitigationAction
from .timeutil import fmt_datetime, fmt_time, utc_offset

_fmt_ts = fmt_time
_fmt_dt = fmt_datetime


def _window_dict(w) -> dict:
    d = asdict(w)
    if isinstance(w, TrafficWindow):
        d["attacks"] = w.attacks
        d["is_attack"] = w.is_attack
    return d


def build_json_log(windows: Sequence, actions: List[MitigationAction]) -> str:
    payload = {
        "windows": [_window_dict(w) for w in windows],
        "mitigations": [asdict(a) for a in actions],
    }
    return json.dumps(payload, indent=2)


def _kb(nbytes: float) -> str:
    if nbytes >= 1_000_000:
        return f"{nbytes / 1_000_000:.1f} MB"
    return f"{nbytes / 1000:.0f} KB"


def _pct(ratio: float, valid: bool) -> str:
    return f"{ratio:.0%}" if valid else "–"


def build_markdown_report(
    windows: Sequence,
    actions: List[MitigationAction],
    service: str,
    total_windows: Optional[int] = None,
    totals: Optional["TrafficTotals"] = None,
) -> str:
    """Render the incident report.

    total_windows: how many windows the run produced in total, when `windows`
    holds only the most recent ones (long-running monitors keep a bounded
    history; the JSON Lines log has the full record).
    totals: whole-run traffic totals (CLI pipeline); computed from `windows`
    when omitted.
    """
    if windows and isinstance(windows[0], WindowStats):
        return _syn_only_report(list(windows), actions, service, total_windows)

    ws: List[TrafficWindow] = list(windows)
    tz = utc_offset(ws[0].window_start) if ws else "UTC"
    if totals is None:
        totals = TrafficTotals()
        for w in ws:
            totals.add(w)

    lines: List[str] = []
    lines.append("# Flood Detector Incident Report")
    lines.append("")
    lines.append(f"**Monitored:** `{service}`  ")
    lines.append(f"**Windows analysed:** {total_windows or len(ws)}  ")
    attack_windows = [w for w in ws if w.is_attack]
    lines.append(f"**Windows with an attack:** {len(attack_windows)}  ")
    lines.append(f"**Mitigations triggered:** {len(actions)}  ")
    lines.append(f"**Times:** local time ({tz})  ")
    lines.append("")

    # ---- summary per attack type ------------------------------------------ #
    lines.append("## Summary")
    lines.append("")
    any_attack = False
    for kind in ATTACK_KINDS:
        hits = [w for w in ws if getattr(w, kind).is_attack]
        if not hits:
            continue
        any_attack = True
        first, last = hits[0], hits[-1]
        lines.append(f"### {ATTACK_LABELS[kind]}")
        lines.append("")
        lines.append(f"Detected between `{_fmt_dt(first.window_start)}` and "
                     f"`{_fmt_dt(last.window_end)}` ({tz}), in {len(hits)} window(s).")
        lines.append("")
        if kind == "syn":
            lines.append(f"- Peak rate: **{max(w.syn.syn_rate for w in hits):.0f} SYN/s**")
            lines.append(f"- Peak half-open ratio: "
                         f"**{max(w.syn.half_open_ratio for w in hits):.0%}**")
            lines.append(f"- Max distinct sources: **{max(w.syn.unique_sources for w in hits)}**")
        elif kind == "udp":
            lines.append(f"- Peak unsolicited UDP: "
                         f"**{max(w.udp.unsolicited_rate for w in hits):.0f} packets/s**")
            lines.append(f"- Max local ports hit in one window: "
                         f"**{max(w.udp.unique_ports for w in hits)}**")
            lines.append(f"- Max distinct sources: **{max(w.udp.unique_sources for w in hits)}**")
            lines.append(f"- “Port unreachable” replies sent: "
                         f"**{sum(w.udp.unreachable_sent for w in hits)}**")
        elif kind == "icmp":
            lines.append(f"- Peak echo requests: **{max(w.icmp.rate for w in hits):.0f}/s**")
            lines.append(f"- Max distinct sources: **{max(w.icmp.unique_sources for w in hits)}**")
        elif kind == "amp":
            svc = Counter(w.amp.top_service for w in hits if w.amp.top_service)
            lines.append(f"- Peak unsolicited reflector traffic: "
                         f"**{max(w.amp.bytes_rate for w in hits) / 1000:.0f} KB/s**")
            lines.append(f"- Abused service: **{svc.most_common(1)[0][0] if svc else '?'}**")
            lines.append(f"- Max distinct reflectors: **{max(w.amp.unique_sources for w in hits)}**")
        lines.append("")
    if not any_attack:
        lines.append("No attack pattern detected. Traffic stayed within normal levels.")
        lines.append("")

    # ---- timeline ---------------------------------------------------------- #
    lines.append("## Timeline")
    lines.append("")
    if total_windows and total_windows > len(ws):
        lines.append(f"_Showing the last {len(ws)} of {total_windows} windows; "
                     f"the JSON Lines log has all of them._")
        lines.append("")
    lines.append(f"| Window ({tz}) | SYN/s | Half-open | UDP pkt/s | Unsolicited | "
                 f"ICMP/s | Amplif. KB/s | In KB/s | Verdict |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---|")
    for w in ws:
        if w.is_attack:
            verdict = "🔴 " + ", ".join(ATTACK_LABELS[k] for k in w.attacks)
        elif w.is_idle:
            verdict = "⚪ idle"
        else:
            verdict = "🟢 clean"
        lines.append(
            f"| {_fmt_ts(w.window_start)}–{_fmt_ts(w.window_end)} "
            f"| {w.syn.syn_rate:.0f} | {_pct(w.syn.half_open_ratio, w.syn.ratio_valid)} "
            f"| {w.udp.rate:.0f} | {_pct(w.udp.unsolicited_ratio, w.udp.ratio_valid)} "
            f"| {w.icmp.rate:.0f} | {w.amp.bytes_rate / 1000:.0f} "
            f"| {w.overview.total_in_bytes / w.span / 1000:.0f} | {verdict} |"
        )
    lines.append("")
    lines.append("_“–” means the window had too few packets (under 20) to judge the "
                 "ratio. Unsolicited = UDP this machine never asked for._")
    lines.append("")

    # ---- traffic overview -------------------------------------------------- #
    lines += totals.markdown()

    # ---- mitigation -------------------------------------------------------- #
    lines.append("## Mitigation trail")
    lines.append("")
    if actions:
        for a in actions:
            mode = "APPLIED" if a.applied else "DRY-RUN"
            lines.append(f"- `{_fmt_ts(a.ts)}` [{mode}] {a.reason}")
            lines.append("  ```")
            for cmd in a.command.splitlines():
                lines.append(f"  {cmd}")
            lines.append("  ```")
    else:
        lines.append("_No mitigation was triggered._")
    lines.append("")
    lines.append("---")
    lines.append("_Generated by Flood Detector. Thresholds are configurable; see "
                 "`flood-detector monitor --help`._")
    lines.append("")
    return "\n".join(lines)


class TrafficTotals:
    """Whole-run traffic overview with bounded memory."""

    MAX_KEYS = 5000

    def __init__(self) -> None:
        self.in_packets: Counter = Counter()
        self.out_packets: Counter = Counter()
        self.in_bytes: Counter = Counter()
        self.out_bytes: Counter = Counter()
        self.remote: Counter = Counter()
        self.ports: Counter = Counter()

    def add(self, w: TrafficWindow) -> None:
        o = w.overview
        self.in_packets.update(o.in_packets)
        self.out_packets.update(o.out_packets)
        self.in_bytes.update(o.in_bytes)
        self.out_bytes.update(o.out_bytes)
        self.remote.update(dict(o.top_remote))
        self.ports.update(dict(o.top_ports))
        for c in (self.remote, self.ports):
            if len(c) > self.MAX_KEYS:
                keep = c.most_common(self.MAX_KEYS // 2)
                c.clear()
                c.update(dict(keep))

    def markdown(self) -> List[str]:
        lines = ["## Traffic overview", ""]
        protos = sorted(set(self.in_packets) | set(self.out_packets))
        if not protos:
            lines += ["_No traffic was captured._", ""]
            return lines
        lines.append("| Protocol | Packets in | Bytes in | Packets out | Bytes out |")
        lines.append("|---|---:|---:|---:|---:|")
        for p in protos:
            lines.append(f"| {p.upper()} | {self.in_packets[p]} | {_kb(self.in_bytes[p])} "
                         f"| {self.out_packets[p]} | {_kb(self.out_bytes[p])} |")
        lines.append("")
        lines.append("**Top remote hosts** (bytes in + out, from each window's top 5):")
        lines.append("")
        for ip, b in self.remote.most_common(5):
            lines.append(f"- `{ip}`: {_kb(b)}")
        lines.append("")
        if self.ports:
            lines.append("**Most-hit local ports** (inbound packets):")
            lines.append("")
            for port, n in self.ports.most_common(5):
                lines.append(f"- `{port}`: {n}")
            lines.append("")
        lines.append("_The overview covers captured traffic. By default `monitor` "
                     "captures TCP handshakes, UDP and ICMP; add `--all-traffic` to "
                     "include every TCP packet._")
        lines.append("")
        return lines


def _syn_only_report(windows: List[WindowStats], actions: List[MitigationAction],
                     service: str, total_windows: Optional[int]) -> str:
    """Report for the original SYN-only engine (library use)."""
    tz = utc_offset(windows[0].window_start) if windows else "UTC"
    attack = [w for w in windows if w.is_attack]
    lines = ["# Flood Detector Incident Report (SYN only)", "",
             f"**Monitored:** `{service}`  ",
             f"**Windows analysed:** {total_windows or len(windows)}  ",
             f"**Times:** local time ({tz})  ", "",
             f"| Window ({tz}) | SYN/s | Half-open | Sources | Verdict |",
             "|---|---:|---:|---:|---|"]
    for w in windows:
        verdict = "🔴 ATTACK" if w.is_attack else ("⚪ idle" if w.syn_count == 0 else "🟢 clean")
        lines.append(f"| {_fmt_ts(w.window_start)}–{_fmt_ts(w.window_end)} "
                     f"| {w.syn_rate:.0f} | {_pct(w.half_open_ratio, w.ratio_valid)} "
                     f"| {w.unique_sources} | {verdict} |")
    lines += ["", f"Attack windows: {len(attack)}. Mitigations: {len(actions)}.", ""]
    return "\n".join(lines)
