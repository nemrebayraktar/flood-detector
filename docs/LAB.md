# Testing guide: from zero risk to a full lab

Work up these levels in order. Each one proves something the previous one can't.

> **Rule zero:** only generate test traffic against machines you own, on a
> network you control. Disrupting anyone else's system is a crime in most
> countries (in Türkiye, Turkish Penal Code article 244), and it teaches you
> nothing a lab wouldn't.

---

## Level 1: Simulation (safe on any computer)

```bash
syn-flood-detector demo
```

Proves the detection logic works. Then experiment:

| Try | What you'll learn |
|---|---|
| `demo --attack-rate 120` | A *low-and-slow* attack stays under the threshold and isn't detected |
| `demo --attack-rate 120 --rate-threshold 60` | Lowering the threshold catches it |
| `demo --rate-threshold 20` | Too low a threshold flags normal traffic (false positives) |
| `demo --attack-sources 1` | A single-source flood is still detected |
| `demo --window 2` | Shorter windows react faster but are noisier |

---

## Level 2: Real packet format (safe, needs scapy)

```bash
pip install -e ".[live]"
syn-flood-detector simulate --pcap attack.pcap
syn-flood-detector replay attack.pcap
```

Open `attack.pcap` in **Wireshark** and apply the display filter
`tcp.flags.syn == 1 && tcp.flags.ack == 0`. You'll see the flood as real TCP
packets, the same view a SOC analyst gets. `replay` works on any capture,
including ones you record yourself.

---

## Level 3: Live capture on your own computers (safe)

`monitor` counts **inbound** connection attempts, the ones other machines make
to yours. Connections your own machine opens (browsing, updates) are ignored,
so a busy laptop never mistakes its own traffic for a flood. Pass
`--all-directions` to count both.

**Step 1: a quiet baseline.** On a laptop, almost nothing connects *to* you,
so most windows show `[idle]`. That is correct, and it proves the sensor stays
silent on normal use.

```bash
# macOS
sudo "$(which syn-flood-detector)" monitor --iface en0 --duration 60
# Linux
sudo syn-flood-detector monitor --iface eth0 --duration 60
```

**Step 2: real inbound traffic between two of your own machines.** Start a
tiny web server on the machine running the sensor, then open it from another
computer on the same network:

```bash
# on the sensor machine (macOS may ask to allow incoming connections: allow)
python3 -m http.server 8000
# find its address
ipconfig getifaddr en0          # macOS
```

From the other computer, open `http://<that address>:8000` in a browser and
refresh a few times. The sensor shows `[clean]` windows with real SYNs and a
half-open ratio near 0%: genuine handshakes, correctly judged healthy.

---

---

## Level 4: Isolated virtual lab (full attack/defence cycle)

```
┌────────────────── host-only network (no internet) ──────────────────┐
│                                                                     │
│   [ attacker VM ]  ───── test traffic ────▶  [ target VM ]          │
│   Kali Linux                                 Ubuntu + web server    │
│                                              + syn-flood-detector   │
└─────────────────────────────────────────────────────────────────────┘
```

1. Create two VMs in VirtualBox, UTM or VMware on a **host-only** network so
   no traffic can leave the lab.
2. On the target: install a web server (`sudo apt install nginx`) and the
   sensor (`sudo ./deploy/install-linux.sh`).
3. On the attacker: use a standard traffic generator (for example `hping3`,
   which ships with Kali) to send SYN packets **to the target VM's IP only**.
4. Watch the target: `journalctl -u syn-flood-detector -f`. You should see the
   windows turn into `ATTACK`, get a Telegram alert, and with
   `--live-mitigate` see the nftables rule appear (`sudo nft list ruleset`).
5. Stop the traffic and confirm the "attack ended" alert.

Record this with a screen recorder. A 30-second clip of *attack → alert →
rule applied → recovery* is the strongest thing you can put in this repo's
README.
