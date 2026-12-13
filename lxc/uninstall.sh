#!/usr/bin/env bash
# Remove caddy-admin-guard. Default keeps config/state/certificate
# for reinstall; --purge deletes them (including token hashes).
#
# Either way, the CADDY_ADMIN_* vars the installer wrote into
# Caddy Panel's env file (/etc/caddy-panel/caddy-panel.env,
# override with PANEL_ENV_FILE) are removed again — but only
# values that still match what the guard wrote. User-edited
# values are left alone and reported. The panel then falls back
# to its default direct loopback admin API connection.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ETC_DIR=/etc/caddy-admin-guard
STATE_DIR=/var/lib/caddy-admin-guard
ENV_FILE="$ETC_DIR/guard.env"
PURGE=0
for arg in "$@"; do
  case $arg in
    --purge) PURGE=1 ;;
    *) echo "Unknown argument: $arg (only --purge)" >&2; exit 1 ;;
  esac
done

# shellcheck source=lxc/panel-env.sh
source "$SRC_DIR/lxc/panel-env.sh"
PANEL_ENV_FILE="${PANEL_ENV_FILE:-$PANEL_ENV_DEFAULT}"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (inside the container)." >&2
  exit 1
fi

# Work out what the installer would have written, before deleting
# guard config/certificate.
if [[ -f $PANEL_ENV_FILE && -f $ENV_FILE ]]; then
  LISTEN_ADDR="$(env_get "$ENV_FILE" LISTEN_ADDR)"
  PANEL_URL="$(listen_to_panel_url "${LISTEN_ADDR:-:2020}")"
  TLS_CERT="$(env_get "$ENV_FILE" TLS_CERT)"
  FINGERPRINT="$(cert_fingerprint "${TLS_CERT:-$STATE_DIR/guard-cert.pem}")"
  panel_env_remove_matching "$PANEL_ENV_FILE" "$PANEL_URL" "$FINGERPRINT" "$ENV_FILE"
  if [[ $PANEL_ENV_CHANGED == 1 ]]; then
    echo "Removed guard-written CADDY_ADMIN_* vars from $PANEL_ENV_FILE."
  else
    echo "No guard-written CADDY_ADMIN_* vars to remove from $PANEL_ENV_FILE."
  fi
  if [[ -n $PANEL_ENV_KEPT ]]; then
    echo "Left user-edited values untouched in $PANEL_ENV_FILE: $PANEL_ENV_KEPT"
  fi
  maybe_restart_panel "$PANEL_ENV_CHANGED"
fi

systemctl disable --now caddy-admin-guard 2>/dev/null || true
rm -f /etc/systemd/system/caddy-admin-guard.service
systemctl daemon-reload
rm -rf /opt/caddy-admin-guard

if [[ $PURGE == 1 ]]; then
  # The one-time panel env backup holds the pre-guard panel env,
  # secrets included; purge means purge.
  remove_panel_env_backup "$PANEL_ENV_FILE"
  rm -rf "$ETC_DIR" "$STATE_DIR"
  if id -u caddyguard >/dev/null 2>&1; then
    userdel caddyguard 2>/dev/null || true
  fi
  echo "Purged config, state, certificate and user."
else
  echo "Kept $ETC_DIR and $STATE_DIR (use --purge to delete)."
fi
echo "Done."
