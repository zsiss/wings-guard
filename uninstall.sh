#!/bin/sh
set -eu

[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo sh uninstall.sh" >&2; exit 1; }

systemctl disable --now wings-guard 2>/dev/null || true
rm -f /etc/systemd/system/wings-guard.service /usr/local/bin/wings-guard
rm -rf /opt/wings-guard /opt/wings-guard.venv
systemctl daemon-reload

if [ "${1:-}" = "--all" ]; then
    rm -rf /etc/wings-guard /var/lib/wings-guard
    echo "Removed, with its settings and history."
else
    echo "Removed. Settings and history are still in /etc/wings-guard and /var/lib/wings-guard."
    echo "To remove them too: sh uninstall.sh --all"
fi
