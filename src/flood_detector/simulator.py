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


# --------------------------------------------------------------------------- #
# Multi-protocol scenario (v0.3)
# --------------------------------------------------------------------------- #
from .events import PacketRecord  # noqa: E402  (kept next to the code that uses it)

ALL_ATTACKS = ("syn", "udp", "icmp", "amp")


@dataclass
class MultiScenarioConfig:
    """Baseline traffic plus a sequence of attacks separated by quiet periods.

    The background traffic is deliberately "busy but healthy" so the demo also
    proves there are no false positives:
      * 25 inbound TCP handshakes/s, nearly all completed
      * DNS: this machine asks a resolver, the answers come back (solicited)
      * a QUIC/HTTP3 video stream: ~120 inbound UDP packets/s from one server,
        all solicited because we keep talking to that server:port
      * one inbound ping per second
    """

    protected_ip: str = "10.0.0.10"
    protected_port: int = 80
    attacks: tuple = ALL_ATTACKS
    baseline_seconds: int = 10
    attack_seconds: int = 10
    quiet_seconds: int = 10

    syn_per_sec: int = 900
    syn_sources: int = 400
    udp_per_sec: int = 800
    udp_sources: int = 300
    icmp_per_sec: int = 400
    icmp_sources: int = 250
    amp_per_sec: int = 300           # reflector answers per second
    amp_reflectors: int = 40
    amp_size: int = 1300             # bytes; big answers are the whole point

    seed: int = 1337
    start_ts: float = 0.0


def generate_records(config: "MultiScenarioConfig | None" = None) -> List[PacketRecord]:
    cfg = config or MultiScenarioConfig()
    rng = random.Random(cfg.seed)
    me = cfg.protected_ip
    out: List[PacketRecord] = []

    def rand_ip(prefix: str) -> str:
        return f"{prefix}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"

    syn_pool = [rand_ip(f"185.{rng.randint(0, 255)}") for _ in range(cfg.syn_sources)]
    udp_pool = [rand_ip(f"45.{rng.randint(0, 255)}") for _ in range(cfg.udp_sources)]
    icmp_pool = [rand_ip(f"91.{rng.randint(0, 255)}") for _ in range(cfg.icmp_sources)]
    reflectors = [(rand_ip(f"203.{rng.randint(0, 255)}"), 53 if i % 4 else 123)
                  for i in range(cfg.amp_reflectors)]
    resolver = "1.1.1.1"
    quic_server, quic_local_port = "142.250.187.14", 58812

    def background(t: float) -> None:
        for _ in range(25):  # inbound web clients
            ts = t + rng.random()
            src = f"10.0.{rng.choice([11, 12, 13])}.{rng.randint(2, 254)}"
            port = rng.randint(30000, 60000)
            out.append(PacketRecord(ts, "tcp", src, me, port, cfg.protected_port, 60, "S"))
            if rng.random() < 0.98:
                out.append(PacketRecord(ts + 0.002, "tcp", me, src, cfg.protected_port,
                                        port, 60, "SA"))
        for _ in range(8):  # our DNS lookups and their answers
            ts = t + rng.random()
            port = rng.randint(49152, 65535)
            out.append(PacketRecord(ts, "udp", me, resolver, port, 53, 72))
            out.append(PacketRecord(ts + 0.015, "udp", resolver, me, 53, port, 160))
        for i in range(20):  # QUIC acks we send to the video server
            out.append(PacketRecord(t + i / 20, "udp", me, quic_server,
                                    quic_local_port, 443, 80))
        for i in range(120):  # the video stream coming back
            out.append(PacketRecord(t + i / 120 + 0.004, "udp", quic_server, me,
                                    443, quic_local_port, 1250))
        ts = t + rng.random()  # a monitoring ping
        out.append(PacketRecord(ts, "icmp", "10.0.12.7", me, 0, 0, 84, "", 8))
        out.append(PacketRecord(ts + 0.001, "icmp", me, "10.0.12.7", 0, 0, 84, "", 0))

    def attack(kind: str, t: float) -> None:
        if kind == "syn":
            for _ in range(cfg.syn_per_sec):
                ts = t + rng.random()
                src = rng.choice(syn_pool)
                out.append(PacketRecord(ts, "tcp", src, me, rng.randint(1024, 65535),
                                        cfg.protected_port, 60, "S"))
                if rng.random() < 0.02:
                    out.append(PacketRecord(ts + 0.002, "tcp", me, src,
                                            cfg.protected_port, 40000, 60, "SA"))
        elif kind == "udp":
            for _ in range(cfg.udp_per_sec):
                out.append(PacketRecord(t + rng.random(), "udp", rng.choice(udp_pool),
                                        me, rng.randint(1024, 65535),
                                        rng.randint(1024, 65535), 540))
            for _ in range(50):  # the OS rate-limits "port unreachable" replies
                out.append(PacketRecord(t + rng.random(), "icmp", me,
                                        rng.choice(udp_pool), 0, 0, 56, "", 3))
        elif kind == "icmp":
            for _ in range(cfg.icmp_per_sec):
                ts = t + rng.random()
                src = rng.choice(icmp_pool)
                out.append(PacketRecord(ts, "icmp", src, me, 0, 0, 84, "", 8))
                out.append(PacketRecord(ts + 0.001, "icmp", me, src, 0, 0, 84, "", 0))
        elif kind == "amp":
            for _ in range(cfg.amp_per_sec):
                ip, sport = rng.choice(reflectors)
                out.append(PacketRecord(t + rng.random(), "udp", ip, me, sport,
                                        rng.randint(1024, 65535), cfg.amp_size))

    t = float(cfg.start_ts)

    def run(seconds: int, kind: "str | None") -> None:
        nonlocal t
        for _ in range(seconds):
            background(t)
            if kind:
                attack(kind, t)
            t += 1.0

    run(cfg.baseline_seconds, None)
    for kind in cfg.attacks:
        run(cfg.attack_seconds, kind)
        run(cfg.quiet_seconds, None)

    out.sort(key=lambda r: r.ts)
    return out
