# Deployment guide

How to run SYN Flood Detector as a real, always-on sensor: on a Linux server,
on a Mac, or on Windows, with Telegram alerts and SIEM-ready logs.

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
| Automatic mitigation | ✅ `nftables` | rule shown, apply manually | rule shown, apply manually |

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
   export SFD_TELEGRAM_TOKEN="123456789:AA..."
   export SFD_TELEGRAM_CHAT_ID="123456789"
   syn-flood-detector demo --telegram
   ```

   You should receive a 🔴 "SYN flood detected" and a 🟢 "SYN flood ended" message.

> The token is a secret. Keep it in environment variables or the service's
> `env` file (permissions `600`). Never commit it to Git.

---

## 3. Linux server (systemd service)

Good targets: a VPS, a home server, a Raspberry Pi, or a lab VM.

```bash
git clone https://github.com/nemrebayraktar/syn-flood-detector.git
cd syn-flood-detector
sudo ./deploy/install-linux.sh
```

The installer:

1. installs `python3-venv`, `libpcap` and `nftables`
2. creates an isolated virtualenv in `/opt/syn-flood-detector`
3. writes the config to `/etc/syn-flood-detector/env` (auto-detects your main interface)
4. installs and starts the `syn-flood-detector` systemd service

The service runs with only the two Linux capabilities it needs
(`CAP_NET_RAW` to capture, `CAP_NET_ADMIN` for firewall rules), restarts on
failure and starts at boot.

**Day-to-day commands**

```bash
sudo nano /etc/syn-flood-detector/env            # interface, port, Telegram, thresholds
sudo systemctl restart syn-flood-detector        # apply changes
journalctl -u syn-flood-detector -f              # live output
tail -f /var/log/syn-flood-detector/events.jsonl # SIEM log
```

**Turning on automatic mitigation:** add `--live-mitigate` to `SFD_EXTRA_ARGS`.
Rules go into a separate nftables table, so they never touch your existing
firewall. To remove them at any time:

```bash
sudo nft delete table inet syn_flood_detector
```

**Uninstall:** `sudo ./deploy/uninstall-linux.sh` (keeps config and logs).

---

## 4. macOS (launchd service)

```bash
git clone https://github.com/nemrebayraktar/syn-flood-detector.git
cd syn-flood-detector
sudo ./deploy/install-macos.sh
```

The installer uses the system Python (`/usr/bin/python3`) instead of a conda
environment, so the service keeps working when you switch environments. It
writes the config to `/usr/local/etc/syn-flood-detector/env` and detects your
default interface (usually `en0` for Wi-Fi).

```bash
sudo nano /usr/local/etc/syn-flood-detector/env
sudo launchctl kickstart -k system/com.nemrebayraktar.syn-flood-detector   # restart
tail -f /usr/local/var/log/syn-flood-detector/sensor.log
sudo ./deploy/uninstall-macos.sh
```

On macOS the sensor detects, logs and alerts. The incident report contains the
`pf` rule to apply, but it isn't applied automatically yet.

**Run once, without installing a service:**

```bash
pip install -e ".[live]"
sudo syn-flood-detector monitor --iface en0 --port 80
```

> **`sudo: syn-flood-detector: command not found`?** You installed it inside a
> conda or virtual environment that `sudo` doesn't see. Pass the full path:
> `sudo "$(which syn-flood-detector)" monitor --iface en0`
>
> **Which interface?** Run `route -n get default | grep interface`. Wi-Fi is
> usually `en0`.

---

## 5. Windows

1. Install **Python** (tick *Add Python to PATH*) and **[Npcap](https://npcap.com)**.
2. Open **PowerShell as Administrator**:

   ```powershell
   git clone https://github.com/nemrebayraktar/syn-flood-detector.git
   cd syn-flood-detector
   pip install -e ".[live]"
   syn-flood-detector monitor --port 80
   ```

3. To pick a specific adapter, list them with
   `python -c "from scapy.all import show_interfaces; show_interfaces()"`
   and pass its name with `--iface`.

On Windows the sensor detects, logs and alerts. The report shows a
`New-NetFirewallRule` command that blocks the worst offending source IP, but it
isn't applied automatically yet. To run it at startup, create a Task Scheduler
task that runs the command above with *"Run with highest privileges"*.

---

## 6. Configuration reference

All commands share these options (`syn-flood-detector <command> --help` shows all):

| Option | Default | Meaning |
|---|---|---|
| `--iface` | system default | network interface to watch (`monitor`) |
| `--port` | all ports | service port to protect |
| `--window` | `5` | seconds per detection window |
| `--rate-threshold` | `150` | SYN/s above which a window can be an attack |
| `--half-open-threshold` | `0.80` | share of unanswered SYNs needed to call it an attack |
| `--log-file` | off | append JSON lines (windows + incidents) |
| `--telegram` | off | start/end alerts (needs `SFD_TELEGRAM_*` env vars) |
| `--live-mitigate` | off | apply firewall rules (Linux) |
| `--duration` | forever | stop after N seconds (`monitor`) |
| `--all-directions` | off | also count connections this machine opens itself (`monitor`; default is inbound only) |
| `--out` | `./reports` | where the Markdown/JSON incident report is written on exit |

**Tuning tip:** run `monitor` for a day without `--live-mitigate`, look at the
SYN/s your server normally sees in `events.jsonl`, and set `--rate-threshold`
to a few times that value.

---

## 7. Sending logs to a SIEM

`events.jsonl` has one JSON object per line:

```json
{"type": "window", "syn_rate": 901.4, "half_open_ratio": 0.98, "unique_sources": 400, "is_attack": true, ...}
{"type": "incident", "kind": "attack_started", "host": "web-01", "service": "eth0:80", ...}
```

- **Wazuh:** add a `<localfile>` block with `<log_format>json</log_format>` and
  `<location>/var/log/syn-flood-detector/events.jsonl</location>`, then write a
  rule on `kind: attack_started`.
- **Elastic / Filebeat:** use a `filestream` input with the `ndjson` parser.
- **Splunk:** monitor the file with `sourcetype=_json`.

Map alerts to MITRE ATT&CK **T1498.001, Network Denial of Service: Direct
Network Flood**.
