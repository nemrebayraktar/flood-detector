"""Alerting: tell a human when an attack starts and when it ends.

Sending a message for every 5-second attack window would flood your phone
during a flood, which is the opposite of helpful. So AlertManager keeps a tiny
state machine and only fires on transitions:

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
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import List, Optional, Protocol

from .detector import WindowStats


@dataclass
class Incident:
    kind: str                 # "attack_started" | "attack_ended"
    ts: float
    host: str
    service: str
    syn_rate: float
    half_open_ratio: float
    unique_sources: int
    top_source: Optional[str] = None
    duration_s: Optional[float] = None
    peak_syn_rate: Optional[float] = None
    max_sources: Optional[int] = None

    def to_text(self) -> str:
        when = datetime.fromtimestamp(self.ts, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
        if self.kind == "attack_started":
            return (
                f"🔴 SYN flood detected on {self.host} ({self.service})\n"
                f"Time: {when}\n"
                f"Rate: {self.syn_rate:.0f} SYN/s | half-open {self.half_open_ratio:.0%}\n"
                f"Sources: {self.unique_sources} (top: {self.top_source})"
            )
        return (
            f"🟢 SYN flood ended on {self.host} ({self.service})\n"
            f"Time: {when}\n"
            f"Duration: {self.duration_s:.0f}s | peak {self.peak_syn_rate:.0f} SYN/s | "
            f"max sources {self.max_sources}"
        )


class Notifier(Protocol):
    def notify(self, incident: Incident) -> None: ...


class ConsoleNotifier:
    def notify(self, incident: Incident) -> None:
        print("\n" + incident.to_text() + "\n", flush=True)


@dataclass
class TelegramNotifier:
    """Send alerts through a Telegram bot.

    Credentials come from the environment, never from code or the repo:
        SFD_TELEGRAM_TOKEN    - bot token from @BotFather
        SFD_TELEGRAM_CHAT_ID  - your chat id
    """

    token: str
    chat_id: str
    timeout: float = 5.0
    api_base: str = "https://api.telegram.org"

    @classmethod
    def from_env(cls) -> "TelegramNotifier":
        token = os.environ.get("SFD_TELEGRAM_TOKEN", "").strip()
        chat_id = os.environ.get("SFD_TELEGRAM_CHAT_ID", "").strip()
        if not token or not chat_id:
            raise ValueError(
                "Telegram alerts need SFD_TELEGRAM_TOKEN and SFD_TELEGRAM_CHAT_ID "
                "environment variables (see docs/DEPLOYMENT.md)."
            )
        return cls(token=token, chat_id=chat_id)

    def notify(self, incident: Incident) -> None:
        url = f"{self.api_base}/bot{self.token}/sendMessage"
        data = urllib.parse.urlencode(
            {"chat_id": self.chat_id, "text": incident.to_text()}
        ).encode()
        try:
            with urllib.request.urlopen(url, data=data, timeout=self.timeout) as resp:
                resp.read()
        except Exception as exc:  # network errors must never stop detection
            print(f"[warn] Telegram alert failed: {exc}", file=sys.stderr)


@dataclass
class JsonlLogger:
    """Append-only JSON Lines log: one line per window and per incident."""

    path: str

    def _write(self, record: dict) -> None:
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    def log_window(self, window: WindowStats) -> None:
        self._write({"type": "window", **asdict(window)})

    def notify(self, incident: Incident) -> None:
        self._write({"type": "incident", **asdict(incident)})


@dataclass
class AlertManager:
    """Turns a stream of WindowStats into start/end incidents."""

    service: str
    notifiers: List[Notifier] = field(default_factory=list)
    host: str = field(default_factory=socket.gethostname)
    in_attack: bool = field(default=False, init=False)
    _started_at: float = field(default=0.0, init=False)
    _peak_rate: float = field(default=0.0, init=False)
    _max_sources: int = field(default=0, init=False)
    incidents: List[Incident] = field(default_factory=list, init=False)

    def process(self, window: WindowStats) -> Optional[Incident]:
        incident: Optional[Incident] = None
        if window.is_attack and not self.in_attack:
            self.in_attack = True
            self._started_at = window.window_start
            self._peak_rate = window.syn_rate
            self._max_sources = window.unique_sources
            incident = Incident(
                kind="attack_started",
                ts=window.window_end,
                host=self.host,
                service=self.service,
                syn_rate=window.syn_rate,
                half_open_ratio=window.half_open_ratio,
                unique_sources=window.unique_sources,
                top_source=window.top_source,
            )
        elif window.is_attack and self.in_attack:
            self._peak_rate = max(self._peak_rate, window.syn_rate)
            self._max_sources = max(self._max_sources, window.unique_sources)
        elif not window.is_attack and self.in_attack:
            self.in_attack = False
            incident = Incident(
                kind="attack_ended",
                ts=window.window_end,
                host=self.host,
                service=self.service,
                syn_rate=window.syn_rate,
                half_open_ratio=window.half_open_ratio,
                unique_sources=window.unique_sources,
                duration_s=window.window_start - self._started_at,
                peak_syn_rate=self._peak_rate,
                max_sources=self._max_sources,
            )
        if incident is not None:
            self.incidents.append(incident)
            for notifier in self.notifiers:
                notifier.notify(incident)
        return incident
