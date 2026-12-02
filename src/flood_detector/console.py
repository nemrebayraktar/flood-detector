"""Send alerts and live metrics to Sentinel Console.

Sentinel Console (shipped with the Wi-Fi Detector project) is a dashboard that
collects events from several sensors, shows them live, pops up a desktop
notification with sound on macOS / Windows / Linux, and can forward them to
Telegram.

    flood-detector monitor --console http://192.168.64.1:8787 --console-key KEY

Messages use the shared Sentinel v1 format (JSON over HTTP POST to
/api/events, key in the X-Sentinel-Key header). Delivery runs on a background
thread with a bounded queue, so an unreachable console never slows detection.
"""

from __future__ import annotations

import json
import queue
import socket
import sys
import threading
import urllib.request
from typing import Optional

from .alerts import Incident

VERSION = 1
LABELS_TR = {"syn": "SYN flood", "udp": "UDP flood", "icmp": "ICMP (ping) flood",
             "amp": "Amplifikasyon saldırısı"}
DETAIL_TR = {"icmp": "gelen ping istekleri"}


def incident_to_event(inc: Incident) -> dict:
    started = inc.kind == "attack_started"
    title = (f"🔴 {inc.label} detected on {inc.host}" if started
             else f"✅ {inc.label} ended on {inc.host}")
    if started:
        text = (f"{inc.rate:.0f} {inc.unit} | {inc.detail} | sources {inc.unique_sources}"
                + (f" (top: {inc.top_source})" if inc.top_source else "")
                + f" | service {inc.service}")
    else:
        text = (f"Lasted {inc.duration_s or 0:.0f}s, peak {inc.peak_rate or 0:.0f} "
                f"{inc.unit}, max sources {inc.max_sources}.")
    label_tr = LABELS_TR.get(inc.attack, inc.label)
    if started:
        title_tr = f"🔴 {inc.host} üzerinde {label_tr} tespit edildi"
        text_tr = (f"{inc.rate:.0f} {inc.unit} | {DETAIL_TR.get(inc.attack, inc.detail)} | "
                   f"kaynak {inc.unique_sources}"
                   + (f" (en yoğun: {inc.top_source})" if inc.top_source else "")
                   + f" | servis {inc.service}")
    else:
        title_tr = f"✅ {inc.host} üzerinde {label_tr} bitti"
        text_tr = (f"{inc.duration_s or 0:.0f} sn sürdü, zirve {inc.peak_rate or 0:.0f} "
                   f"{inc.unit}, en fazla {inc.max_sources} kaynak.")
    return {"v": VERSION, "type": "alert", "sensor": "flood", "host": inc.host,
            "kind": inc.attack, "label": inc.label, "label_tr": label_tr,
            "title_tr": title_tr, "text_tr": text_tr,
            "state": "start" if started else "end",
            "severity": "high" if started else "medium", "ts": inc.ts,
            "title": title, "text": text,
            "details": {"rate": round(inc.rate, 1), "unit": inc.unit,
                        "sources": inc.unique_sources, "top_source": inc.top_source,
                        "service": inc.service}}


def window_to_status(w, host: str) -> dict:
    return {"v": VERSION, "type": "status", "sensor": "flood", "host": host,
            "ts": w.window_end, "attacks": list(w.attacks),
            "metrics": {"syn_rate": round(w.syn.syn_rate, 1),
                        "udp_rate": round(w.udp.rate, 1),
                        "icmp_rate": round(w.icmp.rate, 1),
                        "amp_kbps": round(w.amp.bytes_rate / 1000, 1),
                        "in_kbps": round(w.overview.total_in_bytes / w.span / 1000, 1)}}


class ConsoleSender:
    """A notifier (receives Incidents) that also streams per-window metrics."""

    def __init__(self, url: str, key: str = "", timeout: float = 5.0,
                 host: Optional[str] = None) -> None:
        url = url.rstrip("/")
        if "://" not in url:
            url = "http://" + url
        if not url.endswith("/api/events"):
            url += "/api/events"
        self.url, self.key, self.timeout = url, key, timeout
        self.host = host or socket.gethostname()
        self._q: "queue.Queue[Optional[dict]]" = queue.Queue(maxsize=200)
        self._warned = False
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _post(self, msg: dict) -> None:
        req = urllib.request.Request(
            self.url, data=json.dumps(msg, ensure_ascii=False).encode(), method="POST",
            headers={"Content-Type": "application/json", "X-Sentinel-Key": self.key})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            resp.read()

    def _loop(self) -> None:
        while True:
            msg = self._q.get()
            if msg is None:
                return
            try:
                self._post(msg)
                self._warned = False
            except Exception as exc:   # never stop detection; warn once per outage
                if not self._warned:
                    print(f"[warn] Sentinel Console unreachable ({self.url}): {exc}",
                          file=sys.stderr)
                    self._warned = True

    def _put(self, msg: dict) -> None:
        try:
            self._q.put_nowait(msg)
        except queue.Full:
            pass

    def notify(self, incident: Incident) -> None:
        self._put(incident_to_event(incident))

    def status(self, window) -> None:
        self._put(window_to_status(window, self.host))

    def close(self, timeout: float = 5.0) -> None:
        self._q.put(None)
        self._t.join(timeout)
