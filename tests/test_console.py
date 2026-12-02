"""Sentinel Console hand-off: event format, and a dead console never blocks."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from flood_detector.alerts import Incident
from flood_detector.console import ConsoleSender, incident_to_event


def _inc(kind="attack_started"):
    return Incident(kind=kind, attack="syn", label="SYN flood", ts=1000.0, host="mac",
                    service="en0:80", rate=950, unit="SYN/s", detail="half-open 97%",
                    unique_sources=200, top_source="10.0.0.9", duration_s=12,
                    peak_rate=1200, max_sources=250)


def test_incident_maps_to_shared_format():
    start, end = incident_to_event(_inc()), incident_to_event(_inc("attack_ended"))
    assert start["v"] == 1 and start["sensor"] == "flood" and start["state"] == "start"
    assert start["kind"] == "syn" and "950 SYN/s" in start["text"]
    assert end["state"] == "end" and "peak 1200" in end["text"]
    assert "tespit edildi" in start["title_tr"] and "zirve 1200" in end["text_tr"]


def test_sender_posts_with_key():
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.headers["X-Sentinel-Key"],
                        json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    s = ConsoleSender(f"127.0.0.1:{srv.server_address[1]}", "k")
    s.notify(_inc())
    s.close()
    srv.shutdown()
    assert got and got[0][0] == "k" and got[0][1]["kind"] == "syn"


def test_unreachable_console_does_not_raise():
    s = ConsoleSender("http://127.0.0.1:9", "k", timeout=0.5)
    s.notify(_inc())
    s.close()
