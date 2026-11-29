#!/usr/bin/env bash
# Remove the Flood Detector service and any firewall rules it added.
# Usage:  sudo ./deploy/uninstall-linux.sh   (logs and config are kept)
set -euo pipefail

systemctl disable --now flood-detector 2>/dev/null || true
rm -f /etc/systemd/system/flood-detector.service
systemctl daemon-reload
nft delete table inet flood_detector 2>/dev/null || true
nft delete table inet syn_flood_detector 2>/dev/null || true  # v0.2 name
rm -rf /opt/flood-detector

echo "Service removed and firewall rules cleared."
echo "Kept: /etc/flood-detector (config) and /var/log/flood-detector (logs)."
