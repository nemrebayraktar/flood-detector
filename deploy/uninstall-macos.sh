#!/usr/bin/env bash
# Remove the SYN Flood Detector launchd service on macOS (config and logs are kept).
set -euo pipefail
PLIST=/Library/LaunchDaemons/com.nemrebayraktar.syn-flood-detector.plist
launchctl bootout system "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
rm -rf /usr/local/opt/syn-flood-detector
pfctl -a syn-flood-detector -F all 2>/dev/null || true
echo "Service removed. Kept: /usr/local/etc/syn-flood-detector and /usr/local/var/log/syn-flood-detector."
