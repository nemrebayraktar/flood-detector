# Flood Detector

[![CI](https://github.com/nemrebayraktar/flood-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/nemrebayraktar/flood-detector/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

**🇹🇷 Türkçe: [README.tr.md](README.tr.md)**

A lightweight **flood / DoS detection sensor** for Linux, macOS and Windows.
It watches a live network interface or a capture file and detects four kinds
of flood: **TCP SYN floods, UDP floods, ICMP (ping) floods and DNS/NTP
amplification attacks**. It alerts you on Telegram, writes SIEM-ready logs,
summarises inbound and outbound traffic, and generates firewall rules for each
attack (applied automatically on Linux).

```
  [clean ] SYN    25/s half-open   2% | UDP   128/s unsolicited   0% | ICMP     1/s | in    153 KB/s
  [ATTACK] SYN   925/s half-open  95% | UDP   128/s unsolicited   0% | ICMP     1/s | in    207 KB/s  <- SYN flood

🔴 SYN flood detected on web-01 (eth0:all-ports)
Time: 2026-11-30 01:36:04 (UTC+03:00)
Rate: 925 SYN/s | half-open 95%
Sources: 520 (top: 185.58.203.246)

  [ATTACK] SYN    25/s half-open   1% | UDP   928/s unsolicited  86% | ICMP     1/s | in    585 KB/s  <- UDP flood
  [ATTACK] SYN    25/s half-open   0% | UDP   128/s unsolicited   0% | ICMP   401/s | in    186 KB/s  <- ICMP flood
  [ATTACK] SYN    25/s half-open   2% | UDP   128/s unsolicited   0% | ICMP     1/s | in    543 KB/s  <- Amplification attack
```

## Features

| | |
|---|---|
| 🔍 **Four detectors** | SYN flood, UDP flood, ICMP flood, DNS/NTP/memcached amplification |
| 🧠 **Low false positives** | Two-signal SYN rule; *solicited vs unsolicited* UDP tracking, so a heavy QUIC/HTTP3 video stream is never called a flood |
| ↔️ **Direction-aware** | Counts only traffic aimed **at** this machine; its own browsing never triggers an alert |
| 📡 **Four input modes** | safe simulation · `.pcap` replay · `.pcap` export for Wireshark · live interface capture (IPv4 + IPv6) |
| 🔔 **Alerting** | Telegram message when each attack **starts** and **ends**, never one per window |
| 🖥️ **Live dashboard** | `--console URL` streams alerts and live rates to [Sentinel Console](https://github.com/nemrebayraktar/wifi-detector) (desktop popups with sound on macOS / Windows / Linux) |
| 📊 **Traffic overview** | Packets and bytes in/out per protocol, top remote hosts, most-hit local ports |
| 🛡️ **Mitigation** | Per-attack rules for Linux `nftables` (automatic, own table, one-command undo), macOS `pf` and Windows Firewall |
| 📝 **Reports & logs** | Markdown incident report in local time; JSON Lines for Wazuh / Elastic / Splunk |
| ⚙️ **Runs as a service** | `systemd` (Linux) and `launchd` (macOS) installers with least-privilege hardening |
| ✅ **Tested** | 49 tests, CI on Linux, macOS and Windows with Python 3.9 and 3.12 |

> **Scope:** this is a *defensive* tool. Simulation and pcap export create
> packets in memory or in a file; they never send anything on a network.
> Run live capture and mitigation only on systems you own.

---

## Background: the four attacks

All four are **DoS** (*Denial of Service*) attacks: nothing is broken into and
no data is stolen; the goal is to make a service unreachable. Done from many
machines at once they become **DDoS**.

### SYN flood (TCP)

Every TCP connection starts with a three-way handshake:

```
 Client                         Server
   │ ──── SYN ──────────────────▶ │   "I want to connect"
   │ ◀─── SYN-ACK ─────────────── │   "OK"     ← server reserves a slot
   │ ──── ACK ──────────────────▶ │   "Go"     ← connection established
```

A SYN flood sends thousands of SYNs and never completes the handshake. The
server's table fills with *half-open* connections and real users can't connect.

### UDP flood

UDP has no handshake: packets just arrive. The attacker sprays packets at
random ports from many (often spoofed) addresses. The machine spends CPU and
bandwidth on them and answers each closed port with an ICMP "port unreachable".

### ICMP flood (ping flood)

Thousands of echo requests per second. Every one of them gets an answer, so
the victim's upstream bandwidth fills too.

### Amplification (DNS, NTP, memcached, …)

The attacker sends tiny queries to public servers **with your address forged
as the sender**. The servers send their large answers to you. A 60-byte DNS
query can produce a 3,000-byte answer, so the attacker multiplies their
bandwidth many times over and never touches you directly.

---

## How detection works

Traffic is cut into back-to-back 5-second windows. Each window is judged for
all four attacks:

| Attack | Signal | Default threshold | Why it avoids false alarms |
|---|---|---|---|
| **SYN flood** | SYN rate **and** half-open ratio | 150 SYN/s and 80% | Busy but healthy traffic completes its handshakes |
| **UDP flood** | rate of **unsolicited** inbound UDP | 500 packets/s | Replies to traffic we started (DNS, QUIC video, games) are *solicited* and don't count |
| **ICMP flood** | inbound echo requests | 100 per second | Only pings aimed at us count; our own pings don't |
| **Amplification** | bytes/s of unsolicited UDP **from** reflector ports (DNS 53, NTP 123, SNMP 161, CLDAP 389, SSDP 1900, memcached 11211, …) | 300 KB/s | Answers to our own DNS queries are solicited; these packets are not double-counted as a UDP flood |

**Solicited vs unsolicited.** When this machine sends UDP to `server:port`,
replies from that `server:port` within two minutes are *solicited*. That's the
UDP equivalent of a completed TCP handshake, and it is what lets a laptop
stream video over QUIC at thousands of packets per second without an alert,
while the same rate of packets nobody asked for is flagged immediately.

**Direction.** In `monitor` mode the sensor learns this machine's own IPv4 and
IPv6 addresses and counts only traffic addressed to it (plus the SYN-ACKs it
sends back). `--all-directions` counts everything.

---

## Quick start

```bash
git clone https://github.com/nemrebayraktar/flood-detector.git
cd flood-detector
pip install -e ".[live]"      # ".[live]" adds scapy for pcap + live capture
flood-detector demo           # safe: simulated attacks, no root, no network
```

The demo simulates a busy-but-healthy machine (web clients, DNS, a QUIC video
stream, pings) and then runs the four attacks one after another, with quiet
periods in between.

## Commands

| Command | What it does | Root? |
|---|---|---|
| `flood-detector demo` | Simulated traffic with all four attacks | no |
| `flood-detector simulate --pcap attack.pcap` | Export that scenario as a real `.pcap` for Wireshark | no |
| `flood-detector replay capture.pcap` | Analyse any `.pcap` / `.pcapng` capture | no |
| `flood-detector monitor --iface en0` | Watch a live interface | **yes** |

`syn-flood-detector` (the v0.2 name) still works as an alias.

**Detection options** (all commands): `--window`, `--rate-threshold`,
`--half-open-threshold`, `--udp-threshold`, `--icmp-threshold`,
`--amp-threshold`, `--out`.
**Response options:** `--telegram`, `--log-file events.jsonl`,
`--live-mitigate`, `--platform`.
**`monitor`:** `--iface`, `--duration`, `--port`, `--protocols syn,udp,icmp`,
`--all-traffic`, `--all-directions`.
**`replay`:** `--local <ip>`, `--all-directions`, `--port`.
**Simulation (`demo`, `simulate`):** `--attacks syn,udp,icmp,amp`,
`--attack-seconds`, `--attack-rate`, `--attack-sources`, `--port`, `--seed`.

### Experiments

```bash
flood-detector demo --attacks udp                          # one attack only
flood-detector demo --attacks syn --attack-rate 120        # low-and-slow SYN flood: missed
flood-detector demo --attacks syn --attack-rate 120 --rate-threshold 60   # tuned: caught
flood-detector demo --attacks udp --udp-threshold 2000     # threshold too high: missed
flood-detector demo --rate-threshold 20                    # too sensitive: false positives
flood-detector demo --platform windows                     # see the Windows rules
```

---

## Running it for real

| Guide | |
|---|---|
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Install as a service on Linux / macOS / Windows, Telegram setup, SIEM integration |
| [docs/LAB.md](docs/LAB.md) | Four-level testing guide, from simulation to an isolated VM lab |

Linux server in one command:

```bash
sudo ./deploy/install-linux.sh
journalctl -u flood-detector -f
```

### Sentinel Console (dashboard + desktop alerts)

Run the console on the computer you're looking at, point the sensor at it:

```bash
sentinel-console                                   # prints its address and key
sudo flood-detector monitor --console http://192.168.64.1:8787 --console-key KEY
flood-detector demo --console http://127.0.0.1:8787 --console-key KEY --pace 0.3   # try it
```

The console ships with [wifi-detector](https://github.com/nemrebayraktar/wifi-detector),
so one dashboard shows Wi-Fi attacks and floods side by side.

### Mitigation per attack and platform

| | Linux (`nftables`, automatic) | macOS (`pf`, generated) | Windows Firewall (generated) |
|---|---|---|---|
| **SYN flood** | rate-limit new SYNs | sources over a connection rate → block table | block worst source IP |
| **UDP flood** | rate-limit **new** UDP flows (`ct state new`) | block worst source IP | block worst source IP |
| **ICMP flood** | rate-limit echo requests (v4 + v6) | block echo requests | block echo requests |
| **Amplification** | drop **new** UDP from reflector source ports | block UDP from reflector ports | block worst source IP |

"New" relies on connection tracking: replies to traffic the machine started
are *established*, so DNS answers, QUIC video and games keep flowing while
unsolicited packets are dropped. This is the firewall-side twin of the
detector's solicited/unsolicited idea. Linux rules live in their own table;
remove them with `sudo nft delete table inet flood_detector`.

---

## Architecture

```
  sources.py / simulator.py           protocols.py                      cli.py pipeline
 ┌──────────────────────────┐  PacketRecord  ┌────────────────────┐  TrafficWindow  ┌──────────────────┐
 │ live interface (scapy)   │ ─────────────▶ │ FloodDetector      │ ──────────────▶ │ responder.py     │ firewall rules
 │ .pcap replay             │                │  ├ SYN  (detector) │                 │ alerts.py        │ Telegram, JSONL
 │ simulator (in memory)    │                │  ├ UDP  solicited? │                 │ report.py        │ report + overview
 └──────────────────────────┘                │  ├ ICMP            │                 └──────────────────┘
                                             │  └ amplification   │
                                             └────────────────────┘
```

| Module | Responsibility |
|---|---|
| `events.py` | `PacketEvent` (TCP handshakes) and `PacketRecord` (any packet) |
| `detector.py` | the original SYN-flood engine; its verdicts are unchanged since v0.1 |
| `protocols.py` | `FloodDetector`: fixed windows, UDP / ICMP / amplification, solicited tracking, overview |
| `sources.py` | live capture, pcap read/write, local address discovery (optional scapy) |
| `simulator.py` | deterministic synthetic traffic, SYN-only and multi-protocol |
| `alerts.py` | per-attack start/end state machines, Telegram, JSON Lines |
| `console.py` | sends alerts + per-window metrics to Sentinel Console (background thread) |
| `responder.py` | per-attack, per-OS mitigation (dry-run / live nftables) |
| `report.py` | Markdown and JSON incident reports, traffic totals |
| `cli.py` | commands and the shared pipeline |
| `deploy/` | systemd unit, launchd plist, install/uninstall scripts |

The core engine uses **only the Python standard library**; `scapy` is needed
only for pcap files and live capture.

---

## Development

```bash
pip install -e ".[dev,live]"
pytest -q
```

## Roadmap

- [ ] Automatic mitigation for macOS (`pf`) and Windows
- [ ] Adaptive baselines (learn normal traffic instead of fixed thresholds)
- [ ] TCP ACK / RST floods and HTTP request floods
- [ ] Prometheus `/metrics` endpoint and a Grafana dashboard
- [ ] Map detections to MITRE ATT&CK **T1498.001** (direct flood) and **T1498.002** (reflection amplification)

## License

MIT, see [LICENSE](LICENSE).

**Author:** Necdet Emre Bayraktar
