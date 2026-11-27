#!/usr/bin/env bash
# Install SYN Flood Detector as a launchd background service on macOS.
# Usage (from the repo root):  sudo ./deploy/install-macos.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root:  sudo $0" >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR=/usr/local/opt/syn-flood-detector
CONF_DIR=/usr/local/etc/syn-flood-detector
LOG_DIR=/usr/local/var/log/syn-flood-detector
PLIST=/Library/LaunchDaemons/com.nemrebayraktar.syn-flood-detector.plist

# Use the system python3 (Xcode command line tools), not a conda env, so the
# service keeps working even if you change conda environments later.
PY=/usr/bin/python3
"$PY" -c "import sys; assert sys.version_info >= (3, 9)" || {
  echo "Python 3.9+ is required at $PY (run: xcode-select --install)" >&2; exit 1; }

echo "[1/4] Creating virtualenv in $APP_DIR ..."
mkdir -p "$APP_DIR" "$CONF_DIR" "$LOG_DIR" /usr/local/var/lib/syn-flood-detector/reports
"$PY" -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install -q --upgrade pip
"$APP_DIR/venv/bin/pip" install -q "${REPO_DIR}[live]"

echo "[2/4] Writing config..."
if [[ ! -f "$CONF_DIR/env" ]]; then
  cp "$REPO_DIR/deploy/env.example" "$CONF_DIR/env"
  DEFAULT_IFACE="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"
  sed -i '' "s/^SFD_IFACE=.*/SFD_IFACE=${DEFAULT_IFACE:-en0}/" "$CONF_DIR/env"
  sed -i '' "s/^SFD_EXTRA_ARGS=.*/SFD_EXTRA_ARGS=/" "$CONF_DIR/env"
fi
chmod 600 "$CONF_DIR/env"

cat > "$APP_DIR/run.sh" <<EOF
#!/usr/bin/env bash
set -a; source "$CONF_DIR/env"; set +a
PORT_ARG=""
[[ -n "\${SFD_PORT:-}" ]] && PORT_ARG="--port \$SFD_PORT"
exec "$APP_DIR/venv/bin/syn-flood-detector" monitor --iface "\$SFD_IFACE" \$PORT_ARG \\
  --log-file "$LOG_DIR/events.jsonl" \\
  --out /usr/local/var/lib/syn-flood-detector/reports \$SFD_EXTRA_ARGS
EOF
chmod 755 "$APP_DIR/run.sh"

echo "[3/4] Installing launchd daemon..."
cp "$REPO_DIR/deploy/launchd/com.nemrebayraktar.syn-flood-detector.plist" "$PLIST"
chown root:wheel "$PLIST"
chmod 644 "$PLIST"

echo "[4/4] Starting..."
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"

echo
echo "Done. Useful commands:"
echo "  sudo nano $CONF_DIR/env                       # interface / port / Telegram"
echo "  sudo launchctl kickstart -k system/com.nemrebayraktar.syn-flood-detector   # restart"
echo "  tail -f $LOG_DIR/sensor.log                   # live output"
echo "  sudo ./deploy/uninstall-macos.sh              # remove"
