# SYN Flood Detector

A lightweight **SYN-flood / volumetric DoS detection sensor** with cross-platform
firewall mitigation for **Linux, macOS and Windows**, built for a home SOC /
blue-team lab.

It watches TCP handshake traffic, spots SYN-flood patterns with three combined
statistical signals, and produces the firewall rule that would cut the flood off
on the operating system it runs on. A built-in **synthetic traffic generator**
lets you run the whole *detect → mitigate → report* pipeline on any computer,
with no admin rights and no network access.

> **Scope:** this is a *defensive* tool. The generator creates traffic in memory
> to test the detector and never sends packets to any host. Use live
> mitigation only on systems you own.

---

## Background: what a SYN flood is and how to defend against it

### How a TCP connection starts

Every time you open a website, play an online game or call an API, your device
and the server start with a **three-way handshake**:

```
 Client                         Server
   │ ──── SYN ──────────────────▶ │   "I want to connect"
   │ ◀─── SYN-ACK ─────────────── │   "OK, I'm ready"   ← server reserves memory
   │ ──── ACK ──────────────────▶ │   "Let's go"        ← connection established
```

The key detail is the second step. When the server receives a SYN, it
**reserves a slot in its connection table** and waits for the final ACK. Until
that ACK arrives, the connection is *half-open*.

### The attack

A **SYN flood** abuses that waiting period. The attacker sends thousands of
SYN packets per second and never sends the final ACK, often from spoofed source
IPs. Each SYN takes up a slot, the table fills, and **legitimate users can no
longer connect**. The server hasn't been broken into and may not even crash.
It's just too busy holding fake half-open connections to serve anyone real.

This is a **DoS** (*Denial of Service*) attack: the goal is to take availability
away, not to steal data. When it comes from many machines at once (botnets,
spoofed sources) it becomes a **DDoS** (*Distributed* DoS).

| Who gets hit | Typical impact |
|---|---|
| Web sites, online shops | Customers can't reach the site, so revenue is lost |
| Game servers | Players get disconnected or can't join |
| APIs, banking and payment services | Dependent apps and transactions fail |
| Critical infrastructure | Service outages with real-world consequences |

### How to defend

Defence comes in layers. This project covers the first two:

1. **Detection:** notice the attack quickly and reliably, without false alarms.
2. **Automatic mitigation:** apply a firewall rule that starves the flood while
   real users keep their established connections.
3. *(Beyond this project)* SYN cookies in the OS kernel, load balancers,
   upstream scrubbing by your ISP or CDN.

---

## How detection works

One metric alone causes false alarms. A busy shop on a sale day also gets lots
of SYNs. The detector combines **three signals**:

| Signal | Healthy traffic | During a SYN flood |
|---|---|---|
| **SYN rate** (SYN/s) | close to baseline | far above baseline |
| **Half-open ratio** (SYNs never answered by a SYN-ACK) | ~0% | close to 100% |
| **Source dispersion** (distinct source IPs) | normal client count | hundreds of (spoofed) IPs |

A time window is flagged as an attack **only if the rate AND the half-open ratio
both cross their thresholds**, so heavy but healthy traffic isn't mistaken for an
attack. Source count is reported as context, which means a flood from a single
source is caught too.

Detection is **driven by packet timestamps, not the wall clock**, so the exact
same engine works on synthetic traffic, a replayed capture file, or live traffic.

---

## Install & test on your own computer

The detector, simulator, reports and demo use **only the Python standard
library**, so they run the same way on Windows, macOS and Linux. You only need
**Python 3.9+**.

**1. Install Python** (if needed) from [python.org/downloads](https://www.python.org/downloads/).
On Windows, tick **"Add Python to PATH"** during installation.

**2. Download the project:**

```bash
git clone https://github.com/nemrebayraktar/syn-sentinel-detector.git
cd syn-sentinel-detector
```

(No git? Use the green **Code → Download ZIP** button on GitHub and unzip it.)

**3. Install:**

```bash
pip install -e .
```

**4. Run the demo. It's completely safe:**

```bash
syn-flood-detector demo
```

It generates traffic *inside the program* (normal → attack → recovery), runs
detection and writes reports to `./reports/`. **No packets are sent anywhere and
no admin rights are needed.** You're watching the sensor catch a simulated flood.

Example output:

```
Platform: windows  (mitigation mode: dry-run)
  [clean ]      25 SYN/s  half-open   2%  src  118  #
  [ATTACK]     901 SYN/s  half-open  98%  src  400  #############################
  [clean ]      25 SYN/s  half-open   1%  src  118  #

Detected 4 attack window(s); 4 mitigation action(s).
Reports written to: reports/incident.json, reports/incident_report.md
```

Open `reports/incident_report.md` to see the incident report: summary,
timeline, before/after metrics and the mitigation trail.

---

## Cross-platform mitigation

The tool detects your operating system and generates the matching firewall rule:

| OS | Firewall | Mitigation strategy |
|---|---|---|
| Linux | `nftables` | rate-limit new SYNs to the protected port |
| macOS | `pf` | rate-limit new connections per source |
| Windows | Windows Firewall (PowerShell) | block the worst offending source IP (Windows has no native SYN rate-limit) |

To preview the rule for another OS:

```bash
syn-flood-detector demo --platform windows   # or: darwin (macOS), linux
```

By default everything runs in **dry-run** mode: the command is printed, never
executed. Real enforcement (`--live-mitigate`) is opt-in, currently Linux-only,
and meant for a lab host you own.

### Tuning thresholds

```bash
syn-flood-detector demo --window 5 --rate-threshold 150 --half-open-threshold 0.80
```

---

## Architecture

```
 traffic source           detection            response             output
 ┌──────────────┐ PacketEvent ┌───────────┐ WindowStats ┌────────────┐
 │ simulator    │ ──────────▶ │ detector  │ ──────────▶ │ responder  │
 │ (or capture  │             │ (sliding  │             │ dry-run /  │
 │  file / live)│             │  window)  │             │ OS firewall│
 └──────────────┘             └───────────┘             └─────┬──────┘
                                    │                         │
                                    ▼                         ▼
                                report.py ──▶ incident.json + incident_report.md
```

| Module | Responsibility |
|---|---|
| `events.py` | `PacketEvent`, the only data model the engine sees |
| `detector.py` | sliding-window statistics and the attack verdict |
| `simulator.py` | deterministic synthetic lab traffic |
| `responder.py` | OS-aware mitigation (dry-run / live) |
| `report.py` | JSON event log and Markdown incident report |
| `cli.py` | command-line entry point |

Each module can be tested on its own.

---

## Running the tests

```bash
pip install -e ".[dev]"
pytest -q
```

CI runs the test suite and a demo smoke test on Python 3.9, 3.11 and 3.12 for
every push.

---

## Roadmap

- [ ] Replay real `.pcap` capture files (via `scapy`)
- [ ] Live capture mode for lab use
- [ ] Live mitigation for macOS (`pf`) and Windows
- [ ] Per-source rate limiting in addition to the global limit
- [ ] Live dashboard / Prometheus metrics for a mini-SOC
- [ ] Map detections to MITRE ATT&CK **T1498 (Network Denial of Service)**

## License

MIT, see [LICENSE](LICENSE).
