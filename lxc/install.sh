#!/usr/bin/env bash
# Install caddy-admin-guard into an LXC container (Debian/Ubuntu +
# systemd) that runs next to Caddy. Idempotent: re-running upgrades
# the binary and unit, preserves config, tokens and certificate.
#
# If Caddy Panel is installed on the same host (env file at
# /etc/caddy-panel/caddy-panel.env, override with PANEL_ENV_FILE),
# the installer writes CADDY_ADMIN_URL / CADDY_ADMIN_TOKEN /
# CADDY_ADMIN_TLS_FINGERPRINT into it automatically and restarts
# the panel only if something changed. --no-panel-env opts out;
# then (or if no panel env file exists) the values are printed for
# manual configuration.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR=/opt/caddy-admin-guard
ETC_DIR=/etc/caddy-admin-guard
STATE_DIR=/var/lib/caddy-admin-guard
ENV_FILE="$ETC_DIR/guard.env"
PANEL_ENV_AUTO=1
for arg in "$@"; do
  case $arg in
    --no-panel-env) PANEL_ENV_AUTO=0 ;;
    *) echo "Unknown argument: $arg (only --no-panel-env)" >&2; exit 1 ;;
  esac
done

# shellcheck source=lxc/panel-env.sh
source "$SRC_DIR/lxc/panel-env.sh"
PANEL_ENV_FILE="${PANEL_ENV_FILE:-$PANEL_ENV_DEFAULT}"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (inside the container)." >&2
  exit 1
fi

PANEL_ENV_PRESENT=0
[[ -f $PANEL_ENV_FILE ]] && PANEL_ENV_PRESENT=1
WRITE_PANEL_ENV=0
if [[ $PANEL_ENV_AUTO == 1 && $PANEL_ENV_PRESENT == 1 ]]; then
  WRITE_PANEL_ENV=1
fi

# Binary: build from source if Go is present, else use a prebuilt
# binary placed next to this script / in the repo root. Installed
# atomically (temp + rename, previous kept as .prev for rollback):
# never overwrite a running binary in place.
mkdir -p "$INSTALL_DIR" "$ETC_DIR" "$STATE_DIR"
if command -v go >/dev/null 2>&1; then
  (cd "$SRC_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' \
    -o "$INSTALL_DIR/.caddy-admin-guard.build" .)
  atomic_install_binary "$INSTALL_DIR/.caddy-admin-guard.build" \
    "$INSTALL_DIR/caddy-admin-guard"
  rm -f "$INSTALL_DIR/.caddy-admin-guard.build"
elif [[ -x "$SRC_DIR/caddy-admin-guard" ]]; then
  atomic_install_binary "$SRC_DIR/caddy-admin-guard" \
    "$INSTALL_DIR/caddy-admin-guard"
else
  echo "No Go toolchain and no prebuilt ./caddy-admin-guard binary found." >&2
  echo "Build it elsewhere: CGO_ENABLED=0 go build -o caddy-admin-guard ." >&2
  exit 1
fi

# Dedicated user.
if ! id -u caddyguard >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin caddyguard
fi
chown caddyguard:caddyguard "$STATE_DIR"
chmod 700 "$STATE_DIR"

# Config + token: generated once, hash only stored. The plaintext
# token is kept in a variable only: written to the panel env file
# if possible, otherwise printed once at the end.
PANEL_TOKEN=""
if [[ ! -f "$ENV_FILE" ]]; then
  GEN_OUTPUT="$("$INSTALL_DIR/caddy-admin-guard" gen-token -name panel)"
  TOKEN_HASH_LINE="$(grep '^  TOKEN_HASH=' <<<"$GEN_OUTPUT" | sed 's/^  //')"
  PANEL_TOKEN="$(grep -A1 'shown once' <<<"$GEN_OUTPUT" | tail -1 | sed 's/^  //')"
  cat >"$ENV_FILE" <<EOF
LISTEN_ADDR=:2020
UPSTREAM=http://127.0.0.1:2019
$TOKEN_HASH_LINE
TLS_CERT=$STATE_DIR/guard-cert.pem
TLS_KEY=$STATE_DIR/guard-key.pem
# ALLOW_CIDRS=192.168.1.0/24
# READ_ONLY=1
# AUDIT_LOG=stdout   # or a path under $STATE_DIR (systemd
#                    # ProtectSystem=strict makes other paths
#                    # unwritable; startup fails if it cannot open)
EOF
  chmod 600 "$ENV_FILE"
  echo "Generated panel token; only its hash is stored in $ENV_FILE."
else
  echo "Existing config kept: $ENV_FILE"
fi

# Upgrade with no token in the panel env: mint one now, before the
# guard restarts, so its hash is active. Fresh installs already
# have PANEL_TOKEN; opt-out/no-panel generates nothing.
PANEL_TOKEN="$(ensure_panel_token "$PANEL_ENV_FILE" "$ENV_FILE" \
  "$INSTALL_DIR/caddy-admin-guard" "$WRITE_PANEL_ENV" "$PANEL_TOKEN")"

# Token recovery: if a plaintext token still has to reach the
# panel env (or be printed), persist it mode 600 BEFORE restarting
# anything, so a failed restart cannot lose it. Deleted once the
# token has been delivered.
RECOVERY_FILE="$STATE_DIR/INITIAL_PANEL_TOKEN"
if [[ -n $PANEL_TOKEN ]]; then
  (umask 077 && printf '%s\n' "$PANEL_TOKEN" >"$RECOVERY_FILE")
  chmod 600 "$RECOVERY_FILE"
fi

install -m 0644 "$SRC_DIR/lxc/caddy-admin-guard.service" \
  /etc/systemd/system/caddy-admin-guard.service
systemctl daemon-reload
systemctl enable caddy-admin-guard >/dev/null
if ! systemctl restart caddy-admin-guard; then
  echo "Guard failed to restart with the new binary." >&2
  if rollback_binary "$INSTALL_DIR/caddy-admin-guard"; then
    echo "Rolled back to the previous binary; restarting it." >&2
    systemctl restart caddy-admin-guard || true
  fi
  if [[ -n $PANEL_TOKEN ]]; then
    echo "The undelivered panel token is saved in $RECOVERY_FILE" >&2
    echo "(mode 600). Fix the failure, re-run this installer, or" >&2
    echo "copy it into the panel env manually and delete the file." >&2
  fi
  echo "Check: journalctl -u caddy-admin-guard" >&2
  exit 1
fi
sleep 1
systemctl --no-pager --lines=5 status caddy-admin-guard || true

# Panel connection values, from the actual guard config/cert.
LISTEN_ADDR="$(env_get "$ENV_FILE" LISTEN_ADDR)"
PANEL_URL="$(listen_to_panel_url "${LISTEN_ADDR:-:2020}")"
TLS_CERT="$(env_get "$ENV_FILE" TLS_CERT)"
FINGERPRINT="$(cert_fingerprint "${TLS_CERT:-$STATE_DIR/guard-cert.pem}")"
if [[ -z $FINGERPRINT ]]; then
  FINGERPRINT="$(journalctl -u caddy-admin-guard -n 20 --no-pager 2>/dev/null \
    | grep -o 'fingerprint: [0-9A-F:]*' | tail -1 | sed 's/fingerprint: //' || true)"
fi
echo
echo "TLS fingerprint: ${FINGERPRINT:-unknown (check journalctl -u caddy-admin-guard)}"

if [[ $WRITE_PANEL_ENV == 1 ]]; then
  if [[ -z $FINGERPRINT ]]; then
    echo "Could not determine the guard TLS fingerprint (cert file" >&2
    echo "and journal both unreadable); panel env NOT updated, so" >&2
    echo "an existing fingerprint pin is preserved." >&2
    if [[ -n $PANEL_TOKEN ]]; then
      echo "Undelivered panel token saved in $RECOVERY_FILE." >&2
    fi
    exit 1
  fi
  if ! sync_panel_env "$PANEL_ENV_FILE" "$PANEL_URL" "$PANEL_TOKEN" "$FINGERPRINT"; then
    if [[ -n $PANEL_TOKEN ]]; then
      echo "Undelivered panel token saved in $RECOVERY_FILE." >&2
    fi
    exit 1
  fi
  rm -f "$RECOVERY_FILE"
else
  if [[ $PANEL_ENV_AUTO == 0 ]]; then
    echo "Panel env auto-write skipped (--no-panel-env)."
  else
    echo "No panel env file at $PANEL_ENV_FILE; auto-write skipped."
  fi
  echo "Configure Caddy Panel manually:"
  echo "  CADDY_ADMIN_URL=$PANEL_URL"
  if [[ -n $PANEL_TOKEN ]]; then
    echo "  CADDY_ADMIN_TOKEN=$PANEL_TOKEN"
    echo "  (token shown once; only its hash is stored on this host)"
  else
    echo "  CADDY_ADMIN_TOKEN=<the token issued earlier; if lost,"
    echo "    mint a replacement that actually activates with:"
    echo "    sudo $INSTALL_DIR/caddy-admin-guard add-token -name panel-2"
    echo "    then: sudo systemctl restart caddy-admin-guard>"
  fi
  echo "  CADDY_ADMIN_TLS_FINGERPRINT=$FINGERPRINT"
  rm -f "$RECOVERY_FILE"
fi
echo "Done. Guard listens on ${LISTEN_ADDR:-:2020} (TLS), forwarding to Caddy's admin API."
