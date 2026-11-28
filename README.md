# SYN Flood Detector

[![CI](https://github.com/nemrebayraktar/syn-flood-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/nemrebayraktar/syn-flood-detector/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

**🇹🇷 Türkçe: [README.tr.md](README.tr.md)**

A lightweight **SYN-flood / volumetric DoS detection sensor** for Linux, macOS
and Windows. It watches TCP handshakes on a live network interface or a capture
file, detects SYN floods with three combined statistical signals, alerts you on
Telegram, writes SIEM-ready logs and applies firewall mitigation on Linux.

```
Platform: linux  (mitigation mode: LIVE)
  [clean ]      25 SYN/s  half-open   2%  src  118  #
  [ATTACK]     901 SYN/s  half-open  98%  src  400  #############################

🔴 SYN flood detected on web-01 (eth0:80)
Time: 2026-11-28 01:20:25 (UTC+03:00)
Rate: 901 SYN/s | half-open 98%
Sources: 400 (top: 185.54.125.59)

  [ATTACK]     897 SYN/s  half-open  98%  src  400  #############################
  [clean ]      25 SYN/s  half-open   1%  src  118  #

🟢 SYN flood ended on web-01 (eth0:80)
Time: 2026-11-28 01:20:45 (UTC+03:00)
Duration: 20s | peak 902 SYN/s | max sources 404
```

## Features

| | |
|---|---|
| 🔍 **Detection** | Sliding-window analysis of SYN rate, half-open ratio and source dispersion |
| 📡 **Four input modes** | safe simulation · `.pcap` replay · `.pcap` export for Wireshark · live interface capture |
| 🔔 **Alerting** | Telegram messages on attack **start** and **end** only (no alert spam) |
| 📊 **SIEM-ready logs** | JSON Lines for Wazuh / Elastic / Splunk, mapped to MITRE ATT&CK T1498.001 |
| 🛡️ **Mitigation** | Linux `nftables` (automatic, own table, one-command undo) · macOS `pf` and Windows Firewall rules generated |
| ⚙️ **Runs as a service** | `systemd` (Linux) and `launchd` (macOS) installers with least-privilege hardening |
| 📝 **Incident report** | Markdown report with summary, timeline and mitigation trail |
| ✅ **Tested** | 24 tests, CI on Linux, macOS and Windows with Python 3.9 and 3.12 |

> **Scope:** this is a *defensive* tool. Simulation and pcap export create
> packets in memory or in a file and never send them on a network. Run live
> capture and mitigation only on systems you own.

---

## Background: what a SYN flood is

### How a TCP connection starts

Every website visit, game session or API call starts with a **three-way handshake**:

```
 Client                         Server
   │ ──── SYN ──────────────────▶ │   "I want to connect"
   │ ◀─── SYN-ACK ─────────────── │   "OK"     ← server reserves a slot
   │ ──── ACK ──────────────────▶ │   "Go"     ← connection established
```

After the SYN arrives, the server **reserves memory for the connection** and
waits for the final ACK. Until then the connection is *half-open*.

### The attack

A **SYN flood** sends thousands of SYNs per second and never completes the
handshake, often from spoofed IPs. The server's connection table fills with
half-open entries and **real users can't connect**. Nothing is broken into and
no data is stolen. Availability is what gets taken away. That makes it a
**DoS** (*Denial of Service*) attack, and a **DDoS** when it comes from many
machines at once.

| Target | Impact |
|---|---|
| Web sites and online shops | customers can't reach the site, revenue is lost |
| Game servers | players are disconnected |
| APIs, banking and payment services | dependent apps and transactions fail |
| Critical infrastructure | outages with real-world consequences |

### Where this tool fits

Modern kernels already have **SYN cookies**, and large services sit behind
CDNs and scrubbing centres. What's often missing is **visibility**: knowing an
attack is happening, how big it is, where it comes from, and having a record of
it. That's a SOC analyst's job, and this sensor automates it.

---

## How detection works

One metric alone gives false alarms: a shop on sale day also gets a lot of SYNs.
The detector combines three signals per time window:

| Signal | Healthy | SYN flood |
|---|---|---|
| **SYN rate** (SYN/s) | near baseline | far above baseline |
| **Half-open ratio** (SYNs never answered by a SYN-ACK) | ~0% | close to 100% |
| **Source dispersion** (distinct source IPs) | normal client count | hundreds (spoofed) |

A window is flagged **only if the rate AND the half-open ratio both cross
their thresholds**. Busy but healthy traffic completes its handshakes, so it
isn't mistaken for an attack. Source count is reported as context, which means a
single-source flood is still caught.

Detection is **driven by packet timestamps, not the wall clock**, so the same
engine gives identical results on simulated traffic, a replayed capture or live
traffic. In live mode a clock tick also closes windows while the line is quiet,
so the sensor reports `idle` instead of going silent.

In `monitor` mode only **inbound** handshakes count: SYNs addressed to this
machine and the SYN-ACKs it sends back. Connections the machine opens itself
are ignored, so a busy workstation doesn't mistake its own browsing for an
attack (`--all-directions` counts both). Reports and alerts use local time with
the UTC offset; the JSON log keeps raw epoch timestamps.

---

## Quick start

```bash
git clone https://github.com/nemrebayraktar/syn-flood-detector.git
cd syn-flood-detector
pip install -e ".[live]"      # ".[live]" adds scapy for pcap + live capture
syn-flood-detector demo       # safe: simulated attack, no root, no network
```

## Commands

| Command | What it does | Root? |
|---|---|---|
| `syn-flood-detector demo` | Simulated normal → attack → recovery scenario | no |
| `syn-flood-detector simulate --pcap attack.pcap` | Export that scenario as a real `.pcap` for Wireshark | no |
| `syn-flood-detector replay capture.pcap` | Analyse any `.pcap` / `.pcapng` capture | no |
| `syn-flood-detector monitor --iface eth0 --port 80` | Watch a live interface | **yes** |

Useful options (all commands): `--rate-threshold`, `--half-open-threshold`,
`--window`, `--log-file events.jsonl`, `--telegram`, `--live-mitigate`,
`--platform`; `monitor` also takes `--iface`, `--duration` and `--all-directions`. For simulations: `--attack-rate`, `--attack-sources`,
`--attack-seconds`, `--port`. Run any command with `--help`.

### Experiments

```bash
syn-flood-detector demo --attack-rate 120                     # low-and-slow attack: missed
syn-flood-detector demo --attack-rate 120 --rate-threshold 60 # tuned: caught
syn-flood-detector demo --rate-threshold 20                   # too sensitive: false positives
syn-flood-detector demo --attack-sources 1                    # single source: still caught
syn-flood-detector demo --platform windows                    # see the Windows rule
```

---

## Running it for real

| Guide | |
|---|---|
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Install as a service on Linux / macOS / Windows, Telegram setup, SIEM integration |
| [docs/LAB.md](docs/LAB.md) | Four-level testing guide, from simulation to an isolated VM attack lab |

Linux server in one command:

```bash
sudo ./deploy/install-linux.sh
journalctl -u syn-flood-detector -f
```

### Mitigation per platform

| OS | Firewall | Strategy | Automatic? |
|---|---|---|---|
| Linux | `nftables` | rate-limit new SYNs to the port, in its own table | ✅ with `--live-mitigate` |
| macOS | `pf` | move sources over the connection-rate limit into a block table | rule generated |
| Windows | Windows Firewall | block the worst offending source IP | rule generated |

Linux rules never touch your existing firewall. Remove them with
`sudo nft delete table inet syn_flood_detector`.

---

## Architecture

```
  sources.py / simulator.py        detector.py              cli.py pipeline
 ┌────────────────────────┐  PacketEvent  ┌───────────┐  WindowStats  ┌─────────────────┐
 │ live interface (scapy) │ ────────────▶ │ sliding-  │ ────────────▶ │ responder.py    │ firewall
 │ .pcap replay           │               │ window    │               │ alerts.py       │ Telegram, JSONL
 │ simulator (in memory)  │               │ verdict   │               │ report.py       │ incident report
 └────────────────────────┘               └───────────┘               └─────────────────┘
```

| Module | Responsibility |
|---|---|
| `events.py` | `PacketEvent`, the only data model the engine sees |
| `detector.py` | sliding-window statistics and the attack verdict |
| `sources.py` | live capture, pcap read/write (optional scapy) |
| `simulator.py` | deterministic synthetic traffic |
| `alerts.py` | start/end state machine, Telegram, JSONL logger |
| `responder.py` | OS-aware mitigation (dry-run / live nftables) |
| `report.py` | JSON and Markdown incident report |
| `cli.py` | commands and the shared pipeline |
| `deploy/` | systemd unit, launchd plist, install/uninstall scripts |

The core engine uses **only the Python standard library**. `scapy` is needed
only for pcap and live capture.

---

## Development

```bash
pip install -e ".[dev,live]"
pytest -q
```

## Roadmap

- [ ] Automatic mitigation for macOS (`pf`) and Windows
- [ ] Adaptive baseline (learn normal traffic instead of a fixed threshold)
- [ ] Per-source rate limiting
- [ ] Prometheus `/metrics` endpoint and a Grafana dashboard
- [ ] Detection of other floods (UDP, ICMP, ACK)

## License

MIT, see [LICENSE](LICENSE).

**Author:** Necdet Emre Bayraktar
