# Deployment guide

How to run Flood Detector as a real, always-on sensor (SYN, UDP, ICMP and
amplification floods): on a Linux server, on a Mac, or on Windows, with
Telegram alerts and SIEM-ready logs.

- [1. Requirements](#1-requirements)
- [2. Telegram alerts (optional, 5 minutes)](#2-telegram-alerts-optional-5-minutes)
- [3. Linux server (systemd service)](#3-linux-server-systemd-service)
- [4. macOS (launchd service)](#4-macos-launchd-service)
- [5. Windows](#5-windows)
- [6. Configuration reference](#6-configuration-reference)
- [7. Sending logs to a SIEM](#7-sending-logs-to-a-siem)

---

## 1. Requirements

| | Linux | macOS | Windows |
|---|---|---|---|
| Python | 3.9+ | 3.9+ (`xcode-select --install`) | 3.9+ from python.org |
| Packet capture | `libpcap` (installer adds it) | built in | [Npcap](https://npcap.com) |
| Live capture rights | root / `CAP_NET_RAW` | `sudo` | Administrator |
| Automatic mitigation | ✅ `nftables` | rules shown, apply manually | rules shown, apply manually |

Live capture needs the optional extra: `pip install -e ".[live]"`.

---

## 2. Telegram alerts (optional, 5 minutes)

The sensor sends **two messages per attack**: one when it starts and one when it
ends (duration, peak rate). It never sends one message per window, so your phone
isn't flooded during a flood.

1. In Telegram, open **@BotFather**, send `/newbot` and follow the prompts.
   You'll get a **bot token** like `123456789:AA...`.
2. Open a chat with your new bot and send it any message (e.g. `hi`).
3. In a browser, open
   `https://api.telegram.org/bot<YOUR_TOKEN>/getUpdates`
   and find `"chat":{"id":123456789` in the response. That number is your **chat id**.
4. Test it with the safe demo:

   ```bash
   export FD_TELEGRAM_TOKEN="123456789:AA..."
   export FD_TELEGRAM_CHAT_ID="123456789"
   flood-detector demo --telegram
   ```

   You should receive a 🔴 "… detected" and a 🟢 "… ended" message for each of
   the four simulated attacks (8 in total). Add `--attacks syn` for just two.
   The v0.2 variable names `SFD_TELEGRAM_TOKEN` / `SFD_TELEGRAM_CHAT_ID` still work.

> The token is a secret. Keep it in environment variables or the service's
> `env` file (permissions `600`). Never commit it to Git.

---

## 3. Linux server (systemd service)

Good targets: a VPS, a home server, a Raspberry Pi, or a lab VM.

```bash
git clone https://github.com/nemrebayraktar/flood-detector.git
cd flood-detector
sudo ./deploy/install-linux.sh
```

The installer:

1. installs `python3-venv`, `libpcap` and `nftables`
2. creates an isolated virtualenv in `/opt/flood-detector`
3. writes the config to `/etc/flood-detector/env` (auto-detects your main interface)
4. installs and starts the `flood-detector` systemd service

The service runs with only the two Linux capabilities it needs
(`CAP_NET_RAW` to capture, `CAP_NET_ADMIN` for firewall rules), restarts on
failure and starts at boot.

**Day-to-day commands**

```bash
sudo nano /etc/flood-detector/env            # interface, Telegram, thresholds
sudo systemctl restart flood-detector        # apply changes
journalctl -u flood-detector -f              # live output
tail -f /var/log/flood-detector/events.jsonl # SIEM log
```

**Options** go in `FD_EXTRA_ARGS`, in double quotes when there is more than
one, e.g. `FD_EXTRA_ARGS="--telegram --udp-threshold 2000"`.

**Turning on automatic mitigation:** add `--live-mitigate` to `FD_EXTRA_ARGS`.
Each attack type gets its own rule (SYN rate limit, rate limit on *new* UDP
flows, ping rate limit, drop of *new* UDP from reflector ports). Rules go into a
separate nftables table, so they never touch your existing firewall. To remove
them at any time:

```bash
sudo nft delete table inet flood_detector
```

**Uninstall:** `sudo ./deploy/uninstall-linux.sh` (keeps config and logs).

---

## 4. macOS (launchd service)

```bash
git clone https://github.com/nemrebayraktar/flood-detector.git
cd flood-detector
sudo ./deploy/install-macos.sh
```

The installer uses the system Python (`/usr/bin/python3`) instead of a conda
environment, so the service keeps working when you switch environments. It
writes the config to `/usr/local/etc/flood-detector/env` and detects your
default interface (usually `en0` for Wi-Fi).

```bash
sudo nano /usr/local/etc/flood-detector/env
sudo launchctl kickstart -k system/com.nemrebayraktar.flood-detector   # restart
tail -f /usr/local/var/log/flood-detector/sensor.log
sudo ./deploy/uninstall-macos.sh
```

On macOS the sensor detects, logs and alerts. The incident report contains the
`pf` rules to apply, but they aren't applied automatically yet. Each attack type
loads into its own sub-anchor (`flood-detector/syn`, `/udp`, `/icmp`, `/amp`).
pf only evaluates them if `/etc/pf.conf` references the anchor and pf is on:

```bash
echo 'anchor "flood-detector/*"' | sudo tee -a /etc/pf.conf
sudo pfctl -f /etc/pf.conf && sudo pfctl -e
```

You can check a generated rule without loading it by replacing
`sudo pfctl -a … -f -` with `sudo pfctl -n -f -` (parse only).

**Run once, without installing a service:**

```bash
pip install -e ".[live]"
sudo "$(which flood-detector)" monitor --iface en0
```

> **`sudo: flood-detector: command not found`?** You installed it inside a
> conda or virtual environment that `sudo` doesn't see. Pass the full path:
> `sudo "$(which flood-detector)" monitor --iface en0`
>
> **Which interface?** Run `route -n get default | grep interface`. Wi-Fi is
> usually `en0`.

---

## 5. Windows

1. Install **Python** (tick *Add Python to PATH*) and **[Npcap](https://npcap.com)**.
2. Open **PowerShell as Administrator**:

   ```powershell
   git clone https://github.com/nemrebayraktar/flood-detector.git
   cd flood-detector
   pip install -e ".[live]"
   flood-detector monitor
   ```

3. To pick a specific adapter, list them with
   `python -c "from scapy.all import show_interfaces; show_interfaces()"`
   and pass its name with `--iface`.

On Windows the sensor detects, logs and alerts. The report shows
`New-NetFirewallRule` commands (block the worst offending source IP, or block
inbound pings for an ICMP flood), but they aren't applied automatically yet. To run it at startup, create a Task Scheduler
task that runs the command above with *"Run with highest privileges"*.

---

## 6. Configuration reference

All commands share these options (`flood-detector <command> --help` shows all):

| Option | Default | Meaning |
|---|---|---|
| `--iface` | system default | network interface to watch (`monitor`) |
| `--port` | all ports | SYN detection: only this service port |
| `--protocols` | `syn,udp,icmp` | what to capture (`monitor`); e.g. `syn` alone for lowest CPU |
| `--all-traffic` | off | capture every packet for a complete in/out overview (`monitor`, more CPU) |
| `--window` | `5` | seconds per detection window |
| `--rate-threshold` | `150` | SYN flood: SYN/s |
| `--half-open-threshold` | `0.80` | SYN flood: share of unanswered SYNs |
| `--udp-threshold` | `500` | UDP flood: unsolicited inbound UDP packets/s |
| `--icmp-threshold` | `100` | ICMP flood: inbound echo requests/s |
| `--amp-threshold` | `300` | amplification: unsolicited KB/s from reflector ports |
| `--log-file` | off | append JSON lines (windows + incidents) |
| `--telegram` | off | start/end alerts (needs `FD_TELEGRAM_*` env vars) |
| `--live-mitigate` | off | apply firewall rules (Linux) |
| `--duration` | forever | stop after N seconds (`monitor`) |
| `--all-directions` | off | also count connections this machine opens itself (`monitor`; default is inbound only) |
| `--out` | `./reports` | where the Markdown/JSON incident report is written on exit |

**Tuning tip:** run `monitor` for a day without `--live-mitigate`, look at the
rates your server normally sees in `events.jsonl`, and set each threshold to a
few times that value. Game and VoIP servers legitimately receive a lot of
unsolicited UDP (players connecting to you), so raise `--udp-threshold` there.

**CPU:** every captured packet is parsed in Python. On a busy link (heavy
UDP streaming, or `--all-traffic`) that costs noticeable CPU; `--protocols syn`
is the lightest mode.

---

## 7. Sending logs to a SIEM

`events.jsonl` has one JSON object per line:

```json
{"type": "window", "syn": {"syn_rate": 901.4, "half_open_ratio": 0.98, ...}, "udp": {...}, "icmp": {...}, "amp": {...}, "overview": {...}, "attacks": ["syn"], "is_attack": true}
{"type": "incident", "kind": "attack_started", "attack": "syn", "label": "SYN flood", "host": "web-01", "service": "eth0:all-ports", ...}
```

- **Wazuh:** add a `<localfile>` block with `<log_format>json</log_format>` and
  `<location>/var/log/flood-detector/events.jsonl</location>`, then write a
  rule on `kind: attack_started` (and `attack` for the type).
- **Elastic / Filebeat:** use a `filestream` input with the `ndjson` parser.
- **Splunk:** monitor the file with `sourcetype=_json`.

Map alerts to MITRE ATT&CK: SYN, UDP and ICMP floods are **T1498.001 (Network
Denial of Service: Direct Network Flood)**; amplification is **T1498.002
(Reflection Amplification)**.
