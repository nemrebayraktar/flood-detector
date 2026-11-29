#!/usr/bin/env bash
# Remove the Flood Detector launchd service on macOS (config and logs are kept).
set -euo pipefail
PLIST=/Library/LaunchDaemons/com.nemrebayraktar.flood-detector.plist
launchctl bootout system "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
rm -rf /usr/local/opt/flood-detector
for a in syn udp icmp amp; do pfctl -a "flood-detector/$a" -F all 2>/dev/null || true; done
echo "Service removed. Kept: /usr/local/etc/flood-detector and /usr/local/var/log/flood-detector."
