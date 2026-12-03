"""Alerting: tell a human when an attack starts and when it ends.

Sending a message for every 5-second attack window would flood your phone
during a flood, which is the opposite of helpful. So each attack type (SYN,
UDP, ICMP, amplification) has its own AlertManager, a tiny state machine that
only fires on transitions:

    clean  -> ATTACK   : "attack started"  (with the first window's metrics)
    ATTACK -> clean    : "attack ended"    (duration, peak rate, max sources)

Notifiers receive those incidents. Included:

    ConsoleNotifier   - prints to stdout / journald
    TelegramNotifier  - sends a message through a Telegram bot (stdlib only)
    JsonlLogger       - appends every window and incident as one JSON line,
                        a format SIEMs like Wazuh / ELK / Splunk ingest directly

A notifier failing (e.g. no internet) never stops detection; it's reported
to stderr and the sensor keeps running.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Deque, Dict, List, Optional, Protocol, Union

from .detector import WindowStats
from .protocols import ATTACK_LABELS
from .timeutil import fmt_datetime, utc_offset


@dataclass(frozen=True)
class Signal:
    """One attack type's reading for one window, in alert-friendly form."""

    attack: str                    # "syn" | "udp" | "icmp" | "amp"
    is_attack: bool
    window_start: float
    window_end: float
    rate: float                    # in `unit`
    unit: str                      # e.g. "SYN/s", "pkt/s", "pings/s", "KB/s"
    detail: str                    # e.g. "half-open 98%"
    unique_sources: int
    top_source: Optional[str]


def signal_from_syn(w: WindowStats) -> Signal:
    return Signal("syn", w.is_attack, w.window_start, w.window_end, w.syn_rate,
                  "SYN/s", f"half-open {w.half_open_ratio:.0%}", w.unique_sources,
                  w.top_source)


def signals_from_window(w) -> Dict[str, Signal]:
    """All four readings of a protocols.TrafficWindow."""
    s, e = w.window_start, w.window_end
    u, i, a = w.udp, w.icmp, w.amp
    return {
        "syn": signal_from_syn(w.syn),
        "udp": Signal("udp", u.is_attack, s, e, u.unsolicited_rate, "pkt/s",
                      f"unsolicited UDP, {u.unique_ports} local ports hit",
                      u.unique_sources, u.top_source),
        "icmp": Signal("icmp", i.is_attack, s, e, i.rate, "pings/s",
                       "inbound echo requests", i.unique_sources, i.top_source),
        "amp": Signal("amp", a.is_attack, s, e, a.bytes_rate / 1000, "KB/s",
                      f"unsolicited {a.top_service or 'reflector'} answers, "
                      f"{a.rate:.0f} pkt/s", a.unique_sources, a.top_source),
    }


@dataclass
class Incident:
    kind: str                 # "attack_started" | "attack_ended"
    attack: str               # "syn" | "udp" | "icmp" | "amp"
    label: str                # e.g. "SYN flood"
    ts: float
    host: str
    service: str
    rate: float
    unit: str
    detail: str
    unique_sources: int
    top_source: Optional[str] = None
    duration_s: Optional[float] = None
    peak_rate: Optional[float] = None
    max_sources: Optional[int] = None

    def to_text(self) -> str:
        when = f"{fmt_datetime(self.ts)} ({utc_offset(self.ts)})"
        if self.kind == "attack_started":
            return (
                f"🔴 {self.label} detected on {self.host} ({self.service})\n"
                f"Time: {when}\n"
                f"Rate: {self.rate:.0f} {self.unit} | {self.detail}\n"
                f"Sources: {self.unique_sources} (top: {self.top_source})"
            )
        return (
            f"🟢 {self.label} ended on {self.host} ({self.service})\n"
            f"Time: {when}\n"
            f"Duration: {self.duration_s:.0f}s | peak {self.peak_rate:.0f} {self.unit} | "
            f"max sources {self.max_sources}"
        )


class Notifier(Protocol):
    def notify(self, incident: Incident) -> None: ...


class ConsoleNotifier:
    def notify(self, incident: Incident) -> None:
        print("\n" + incident.to_text() + "\n", flush=True)


@dataclass
class TelegramNotifier:
    """Send alerts through a Telegram bot, from a background thread.

    Credentials come from the environment, never from code or the repo:
        FD_TELEGRAM_TOKEN    - bot token from @BotFather
        FD_TELEGRAM_CHAT_ID  - your chat id
    (The v0.2 names SFD_TELEGRAM_TOKEN / SFD_TELEGRAM_CHAT_ID still work.)

    Detection never waits for Telegram. When the internet is down, alerts wait
    in a queue and are sent in order once the connection is back.
    """

    token: str
    chat_id: str
    timeout: float = 5.0
    api_base: str = "https://api.telegram.org"
    max_queue: int = 200

    def __post_init__(self) -> None:
        self._pending: Deque[str] = deque(maxlen=self.max_queue)
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._closing = False
        self._offline = False

    @classmethod
    def from_env(cls) -> "TelegramNotifier":
        env = os.environ
        token = (env.get("FD_TELEGRAM_TOKEN") or env.get("SFD_TELEGRAM_TOKEN") or "").strip()
        chat_id = (env.get("FD_TELEGRAM_CHAT_ID") or env.get("SFD_TELEGRAM_CHAT_ID")
                   or "").strip()
        if not token or not chat_id:
            raise ValueError(
                "Telegram alerts need FD_TELEGRAM_TOKEN and FD_TELEGRAM_CHAT_ID "
                "environment variables (see docs/DEPLOYMENT.md)."
            )
        return cls(token=token, chat_id=chat_id)

    def notify(self, incident: Incident) -> None:
        with self._lock:
            self._pending.append(incident.to_text())
            if self._thread is None:
                self._thread = threading.Thread(target=self._loop, daemon=True)
                self._thread.start()
        self._wake.set()

    def _send(self, text: str) -> None:
        url = f"{self.api_base}/bot{self.token}/sendMessage"
        data = urllib.parse.urlencode({"chat_id": self.chat_id, "text": text}).encode()
        with urllib.request.urlopen(url, data=data, timeout=self.timeout) as resp:
            resp.read()

    def _loop(self) -> None:
        delay = 5.0
        while True:
            with self._lock:
                text = self._pending[0] if self._pending else None
            if text is None:
                if self._closing:
                    return
                self._wake.wait()
                self._wake.clear()
                continue
            try:
                self._send(text)
            except Exception as exc:  # network errors must never stop detection
                if not self._offline:
                    print(f"[warn] Telegram alert failed: {exc} (queued, will retry)",
                          file=sys.stderr)
                    self._offline = True
                if self._closing:
                    return
                self._wake.wait(delay)
                self._wake.clear()
                delay = min(delay * 2, 300.0)
                continue
            with self._lock:
                if self._pending and self._pending[0] is text:
                    self._pending.popleft()
            if self._offline:
                print("[info] Telegram reachable again, queued alerts sent.", file=sys.stderr)
                self._offline = False
            delay = 5.0

    @property
    def queued(self) -> int:
        return len(self._pending)

    def close(self, timeout: float = 5.0) -> None:
        """Try to deliver what's queued (up to `timeout` seconds), then stop."""
        self._closing = True
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout)


@dataclass
class JsonlLogger:
    """Append-only JSON Lines log: one line per window and per incident."""

    path: str

    def _write(self, record: dict) -> None:
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def log_window(self, window) -> None:
        record = {"type": "window", **asdict(window)}
        attacks = getattr(window, "attacks", None)
        if attacks is not None:
            record["attacks"] = attacks
            record["is_attack"] = bool(attacks)
        self._write(record)

    def notify(self, incident: Incident) -> None:
        self._write({"type": "incident", **asdict(incident)})


LABELS = ATTACK_LABELS


@dataclass
class AlertManager:
    """Turns a stream of readings for ONE attack type into start/end incidents."""

    service: str
    notifiers: List[Notifier] = field(default_factory=list)
    host: str = field(default_factory=socket.gethostname)
    attack: str = "syn"
    in_attack: bool = field(default=False, init=False)
    _started_at: float = field(default=0.0, init=False)
    _peak_rate: float = field(default=0.0, init=False)
    _max_sources: int = field(default=0, init=False)
    incidents: List[Incident] = field(default_factory=list, init=False)

    def process(self, reading: Union[Signal, WindowStats]) -> Optional[Incident]:
        sig = signal_from_syn(reading) if isinstance(reading, WindowStats) else reading
        incident: Optional[Incident] = None
        label = LABELS.get(sig.attack, sig.attack)
        if sig.is_attack and not self.in_attack:
            self.in_attack = True
            self._started_at = sig.window_start
            self._peak_rate = sig.rate
            self._max_sources = sig.unique_sources
            incident = Incident(
                kind="attack_started", attack=sig.attack, label=label,
                ts=sig.window_end, host=self.host, service=self.service,
                rate=sig.rate, unit=sig.unit, detail=sig.detail,
                unique_sources=sig.unique_sources, top_source=sig.top_source,
            )
        elif sig.is_attack and self.in_attack:
            self._peak_rate = max(self._peak_rate, sig.rate)
            self._max_sources = max(self._max_sources, sig.unique_sources)
        elif not sig.is_attack and self.in_attack:
            self.in_attack = False
            incident = Incident(
                kind="attack_ended", attack=sig.attack, label=label,
                ts=sig.window_end, host=self.host, service=self.service,
                rate=sig.rate, unit=sig.unit, detail=sig.detail,
                unique_sources=sig.unique_sources,
                duration_s=sig.window_start - self._started_at,
                peak_rate=self._peak_rate, max_sources=self._max_sources,
            )
        if incident is not None:
            self.incidents.append(incident)
            for notifier in self.notifiers:
                notifier.notify(incident)
        return incident


@dataclass
class AlertHub:
    """One AlertManager per attack type, fed from multi-protocol windows."""

    service: str
    notifiers: List[Notifier] = field(default_factory=list)
    host: str = field(default_factory=socket.gethostname)
    managers: Dict[str, AlertManager] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        for kind in LABELS:
            self.managers[kind] = AlertManager(self.service, self.notifiers,
                                               self.host, kind)

    def process(self, window) -> List[Incident]:
        out = []
        for kind, sig in signals_from_window(window).items():
            inc = self.managers[kind].process(sig)
            if inc is not None:
                out.append(inc)
        return out

    @property
    def incidents(self) -> List[Incident]:
        return sorted((i for m in self.managers.values() for i in m.incidents),
                      key=lambda i: i.ts)
