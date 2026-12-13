#!/usr/bin/env bash
# Remove caddy-admin-guard. Default keeps config/state/certificate
# for reinstall; --purge deletes them (including token hashes).
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (inside the container)." >&2
  exit 1
fi

systemctl disable --now caddy-admin-guard 2>/dev/null || true
rm -f /etc/systemd/system/caddy-admin-guard.service
systemctl daemon-reload
rm -rf /opt/caddy-admin-guard

if [[ "${1:-}" == "--purge" ]]; then
  rm -rf /etc/caddy-admin-guard /var/lib/caddy-admin-guard
  if id -u caddyguard >/dev/null 2>&1; then
    userdel caddyguard 2>/dev/null || true
  fi
  echo "Purged config, state, certificate and user."
else
  echo "Kept /etc/caddy-admin-guard and /var/lib/caddy-admin-guard (use --purge to delete)."
fi
echo "Done."
