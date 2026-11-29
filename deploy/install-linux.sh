#!/usr/bin/env bash
# Install Flood Detector as a systemd service on Linux.
# Usage (from the repo root):  sudo ./deploy/install-linux.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root:  sudo $0" >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR=/opt/flood-detector
CONF_DIR=/etc/flood-detector

echo "[1/5] Installing system packages (python3-venv, libpcap, nftables)..."
if command -v apt-get >/dev/null; then
  apt-get update -qq
  apt-get install -y -qq python3-venv libpcap0.8 nftables
elif command -v dnf >/dev/null; then
  dnf install -y -q python3 libpcap nftables
else
  echo "  Unknown package manager: install python3-venv, libpcap and nftables yourself."
fi

echo "[2/5] Creating virtualenv in $APP_DIR ..."
mkdir -p "$APP_DIR"
python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install -q --upgrade pip
"$APP_DIR/venv/bin/pip" install -q "${REPO_DIR}[live]"

echo "[3/5] Creating config, log and report directories..."
mkdir -p "$CONF_DIR" /var/log/flood-detector /var/lib/flood-detector/reports
if [[ ! -f "$CONF_DIR/env" ]]; then
  cp "$REPO_DIR/deploy/env.example" "$CONF_DIR/env"
  # Pre-fill the interface used for the default route, if we can find it.
  DEFAULT_IFACE="$(ip route show default 2>/dev/null | awk '{print $5; exit}')"
  if [[ -n "${DEFAULT_IFACE:-}" ]]; then
    sed -i "s/^FD_IFACE=.*/FD_IFACE=$DEFAULT_IFACE/" "$CONF_DIR/env"
  fi
  # Don't enable Telegram until credentials are filled in.
  sed -i "s/^FD_EXTRA_ARGS=.*/FD_EXTRA_ARGS=/" "$CONF_DIR/env"
fi
chmod 600 "$CONF_DIR/env"

echo "[4/5] Installing systemd unit..."
cp "$REPO_DIR/deploy/systemd/flood-detector.service" /etc/systemd/system/
systemctl daemon-reload

echo "[5/5] Enabling and starting the service..."
systemctl enable --now flood-detector

echo
echo "Done. Useful commands:"
echo "  sudo nano $CONF_DIR/env                      # change interface / port / Telegram"
echo "  sudo systemctl restart flood-detector    # apply config changes"
echo "  journalctl -u flood-detector -f          # watch live output"
echo "  tail -f /var/log/flood-detector/events.jsonl"
