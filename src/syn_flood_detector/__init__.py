"""SYN Flood Detector: a lightweight SYN-flood / volumetric DoS detection sensor.

    events.py     -> PacketEvent, the only data model the engine sees
    detector.py   -> sliding-window statistical detection engine
    sources.py    -> live capture and pcap read/write (optional scapy)
    simulator.py  -> synthetic lab traffic (baseline + controlled attack burst)
    alerts.py     -> attack start/end alerts: console, Telegram, JSON Lines
    responder.py  -> OS-aware mitigation (dry-run by default, nftables live)
    report.py     -> JSON + Markdown incident report
    cli.py        -> commands: demo, simulate, replay, monitor

Nothing touches a real network unless you run `monitor` (capture) or pass
`--live-mitigate` (firewall rules).
"""

__version__ = "0.2.1"
