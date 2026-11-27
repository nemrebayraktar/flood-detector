"""SYN Flood Detector: a lightweight SYN-flood / volumetric DoS detection sensor.

The package is intentionally split so each part is testable in isolation:

    events.py     -> the PacketEvent data model (the only thing the engine sees)
    detector.py   -> sliding-window statistical detection engine
    simulator.py  -> synthetic lab traffic (baseline + controlled attack burst)
    responder.py  -> mitigation actions (dry-run by default, nftables optional)
    report.py     -> JSON event log + Markdown incident report
    cli.py        -> wires everything together (`syn-flood-detector demo`)

Nothing here touches a real network unless you explicitly opt into live mode.
"""

__version__ = "0.1.0"
