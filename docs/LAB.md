# Testing guide: from zero risk to a full lab

Work up these levels in order. Each one proves something the previous one can't.

> **Rule zero:** only generate test traffic against machines you own, on a
> network you control. Disrupting anyone else's system is a crime in most
> countries (in Türkiye, Turkish Penal Code article 244), and it teaches you
> nothing a lab wouldn't.

---

## Level 1: Simulation (safe on any computer)

```bash
flood-detector demo
```

Simulates a busy-but-healthy machine (web clients, DNS lookups, a QUIC video
stream, pings), then a SYN flood, a UDP flood, a ping flood and a DNS/NTP
amplification attack, each followed by a quiet period. Every attack should be
detected in its own windows and named correctly, with no alerts in between.
Then experiment:

| Try | What you'll learn |
|---|---|
| `demo --attacks udp` | Run one attack on its own |
| `demo --attacks syn --attack-rate 120` | A *low-and-slow* SYN flood stays under the threshold and isn't detected |
| `demo --attacks syn --attack-rate 120 --rate-threshold 60` | Lowering the threshold catches it |
| `demo --attacks udp --udp-threshold 2000` | A threshold set for a busy game server misses a small flood |
| `demo --rate-threshold 20` | Too low a threshold flags normal traffic (false positives) |
| `demo --attacks syn --attack-sources 1` | A single-source flood is still detected |
| `demo --window 2` | Shorter windows react faster but are noisier |

Notice that the background QUIC stream sends well over 100 UDP packets per
second all the time and never counts as a flood: every one of those packets is
*solicited*.

---

## Level 2: Real packet format (safe, needs scapy)

```bash
pip install -e ".[live]"
flood-detector simulate --pcap attack.pcap      # ~30 s, ~25 MB
flood-detector replay attack.pcap
```

`replay` must give exactly the same verdicts as `demo`. Open `attack.pcap` in
**Wireshark** and try these display filters, the same views a SOC analyst uses:

| Filter | Shows |
|---|---|
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | the SYN flood |
| `udp && !(udp.srcport == 443) && !(udp.port == 53)` | the UDP flood |
| `icmp.type == 8` | the ping flood |
| `udp.srcport == 53 \|\| udp.srcport == 123` | DNS / NTP answers, including the amplification |

`replay` works on any capture, including ones you record yourself. It guesses
which address is "this machine" (the most targeted one); override with
`--local 192.168.1.34`.

---

## Level 3: Live capture on your own computers (safe)

`monitor` counts **inbound** traffic only: what other machines send *to*
yours. Connections your own machine opens (browsing, updates, video) are
ignored, so a busy laptop never mistakes its own traffic for a flood. Pass
`--all-directions` to count both.

**Step 1: a quiet baseline.** On a laptop, little arrives unasked, so most
windows show `[idle]` or `[clean]` with small numbers. That is correct, and it
proves the sensor stays quiet on normal use. Check that the first lines list
your IPv4 address (e.g. `192.168.1.34`).

```bash
# macOS
sudo "$(which flood-detector)" monitor --iface en0 --duration 60
# Linux
sudo flood-detector monitor --iface eth0 --duration 60
```

**Step 2: real inbound traffic between two of your own machines.** Start a
tiny web server on the machine running the sensor, then connect to it from
another computer on the same network:

```bash
# on the sensor machine (macOS may ask to allow incoming connections: allow)
python3 -m http.server 8000
ipconfig getifaddr en0          # its address (macOS)
```

From a Windows PC (PowerShell), with `IP` replaced by that address:

```powershell
1..100 | % { curl.exe -s -o NUL http://IP:8000/ }   # 100 real TCP connections
ping -n 20 IP                                       # 20 real pings
```

The sensor shows `[clean]` windows with real inbound SYNs (half-open near 0%)
and real echo requests: genuine traffic, correctly judged healthy. A browser
refresh alone isn't enough, because browsers reuse one connection.

---

## Level 4: Isolated virtual lab (full attack/defence cycle)

```
┌────────────────── host-only network (no internet) ──────────────────┐
│                                                                     │
│   [ attacker VM ]  ───── test traffic ────▶  [ target VM ]          │
│   Kali Linux                                 Ubuntu + web server    │
│                                              + flood-detector       │
└─────────────────────────────────────────────────────────────────────┘
```

1. Create two VMs in VirtualBox, UTM or VMware on a **host-only** network so
   no traffic can leave the lab.
2. On the target: install a web server (`sudo apt install nginx`) and the
   sensor (`sudo ./deploy/install-linux.sh`).
3. On the attacker: use a standard traffic generator (for example `hping3`,
   which ships with Kali) to send SYN, UDP or ICMP test traffic **to the
   target VM's IP only**.
4. Watch the target: `journalctl -u flood-detector -f`. You should see the
   windows turn into `ATTACK` with the right attack name, get a Telegram alert,
   and with `--live-mitigate` see the matching nftables rule appear
   (`sudo nft list table inet flood_detector`).
5. Stop the traffic and confirm the "ended" alert.

Record this with a screen recorder. A 30-second clip of *attack → alert →
rule applied → recovery* is the strongest thing you can put in this repo's
README.
