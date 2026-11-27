"""Synthetic lab traffic generator.

This is NOT an attack tool. It fabricates in-memory PacketEvent objects so you
can exercise and demo the detector on any machine, with no network, no root,
and no traffic ever leaving the process. It models three phases:

    1. baseline  - normal clients: SYN quickly followed by SYN-ACK (healthy)
    2. attack    - a SYN flood: many bare SYNs, almost no SYN-ACKs
    3. recovery  - back to baseline (so the report shows the drop after mitigation)

Everything is deterministic given a seed, so tests and demos are repeatable.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import List

from .events import PacketEvent


@dataclass
class ScenarioConfig:
    protected_ip: str = "10.0.0.10"
    protected_port: int = 80

    baseline_seconds: int = 20
    attack_seconds: int = 20
    recovery_seconds: int = 20

    baseline_syn_per_sec: int = 25      # healthy client load
    attack_syn_per_sec: int = 900       # flood volume
    attack_sources: int = 400           # distinct (spoofed) source IPs
    attack_completion_rate: float = 0.02  # fraction of flood SYNs that complete

    seed: int = 1337
    start_ts: float = 0.0   # epoch seconds of the first packet (0 = deterministic)


def _rand_client_ip(rng: random.Random) -> str:
    """A normal-looking client address from a few benign /24s."""
    third = rng.choice([11, 12, 13])
    return f"10.0.{third}.{rng.randint(2, 254)}"


def _rand_spoofed_ip(rng: random.Random, pool: List[str]) -> str:
    return rng.choice(pool)


def generate(config: ScenarioConfig | None = None) -> List[PacketEvent]:
    """Build the full baseline -> attack -> recovery event stream."""
    cfg = config or ScenarioConfig()
    rng = random.Random(cfg.seed)
    events: List[PacketEvent] = []
    t = float(cfg.start_ts)

    # Pre-generate the spoofed source pool once.
    spoof_pool = [
        f"185.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        for _ in range(cfg.attack_sources)
    ]

    def emit_handshake(ts: float, src: str, completed: bool) -> None:
        # Client SYN.
        events.append(PacketEvent(ts, src, cfg.protected_ip, cfg.protected_port, "S"))
        if completed:
            # Server SYN-ACK a few ms later: the handshake is answered.
            events.append(
                PacketEvent(ts + 0.002, cfg.protected_ip, src, cfg.protected_port, "SA")
            )

    def run_phase(duration: int, rate: int, attack: bool) -> None:
        nonlocal t
        for _ in range(duration):
            for _ in range(rate):
                ts = t + rng.random()  # spread within the 1-second slot
                if attack:
                    src = _rand_spoofed_ip(rng, spoof_pool)
                    completed = rng.random() < cfg.attack_completion_rate
                else:
                    src = _rand_client_ip(rng)
                    completed = rng.random() < 0.98  # healthy completion
                emit_handshake(ts, src, completed)
            t += 1.0

    run_phase(cfg.baseline_seconds, cfg.baseline_syn_per_sec, attack=False)
    run_phase(cfg.attack_seconds, cfg.attack_syn_per_sec, attack=True)
    run_phase(cfg.recovery_seconds, cfg.baseline_syn_per_sec, attack=False)

    events.sort(key=lambda e: e.ts)
    return events
