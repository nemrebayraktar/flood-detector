"""Flood Detector: a lightweight flood / DoS detection sensor.

Detects TCP SYN floods, UDP floods, ICMP floods and DNS/NTP amplification.

    events.py     -> PacketEvent (TCP handshakes) and PacketRecord (any packet)
    detector.py   -> the original sliding-window SYN-flood engine
    protocols.py  -> FloodDetector: UDP / ICMP / amplification + overview
    sources.py    -> live capture and pcap read/write (optional scapy)
    simulator.py  -> synthetic lab traffic (SYN-only and multi-protocol)
    alerts.py     -> per-attack start/end alerts: console, Telegram, JSON Lines
    responder.py  -> per-attack, OS-aware mitigation (dry-run by default)
    report.py     -> JSON + Markdown incident report with traffic overview
    cli.py        -> commands: demo, simulate, replay, monitor

Nothing touches a real network unless you run `monitor` (capture) or pass
`--live-mitigate` (firewall rules).
"""

__version__ = "0.3.0"
