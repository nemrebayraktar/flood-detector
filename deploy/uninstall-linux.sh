#!/usr/bin/env bash
# Remove the SYN Flood Detector service and any firewall rules it added.
# Usage:  sudo ./deploy/uninstall-linux.sh   (logs and config are kept)
set -euo pipefail

systemctl disable --now syn-flood-detector 2>/dev/null || true
rm -f /etc/systemd/system/syn-flood-detector.service
systemctl daemon-reload
nft delete table inet syn_flood_detector 2>/dev/null || true
rm -rf /opt/syn-flood-detector

echo "Service removed and firewall rules cleared."
echo "Kept: /etc/syn-flood-detector (config) and /var/log/syn-flood-detector (logs)."
