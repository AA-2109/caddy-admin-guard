#!/usr/bin/env bash
# Install caddy-admin-guard into an LXC container (Debian/Ubuntu +
# systemd) that runs next to Caddy. Idempotent: re-running upgrades
# the binary and unit, preserves config, tokens and certificate.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR=/opt/caddy-admin-guard
ETC_DIR=/etc/caddy-admin-guard
STATE_DIR=/var/lib/caddy-admin-guard
ENV_FILE="$ETC_DIR/guard.env"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (inside the container)." >&2
  exit 1
fi

# Binary: build from source if Go is present, else use a prebuilt
# binary placed next to this script / in the repo root.
mkdir -p "$INSTALL_DIR" "$ETC_DIR" "$STATE_DIR"
if command -v go >/dev/null 2>&1; then
  (cd "$SRC_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' \
    -o "$INSTALL_DIR/caddy-admin-guard" .)
elif [[ -x "$SRC_DIR/caddy-admin-guard" ]]; then
  install -m 0755 "$SRC_DIR/caddy-admin-guard" "$INSTALL_DIR/caddy-admin-guard"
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

# Config + token: generated once, hash only stored.
if [[ ! -f "$ENV_FILE" ]]; then
  GEN_OUTPUT="$("$INSTALL_DIR/caddy-admin-guard" gen-token -name panel)"
  TOKEN_HASH_LINE="$(grep '^  TOKEN_HASH=' <<<"$GEN_OUTPUT" | sed 's/^  //')"
  cat >"$ENV_FILE" <<EOF
LISTEN_ADDR=:2020
UPSTREAM=http://127.0.0.1:2019
$TOKEN_HASH_LINE
TLS_CERT=$STATE_DIR/guard-cert.pem
TLS_KEY=$STATE_DIR/guard-key.pem
# ALLOW_CIDRS=192.168.1.0/24
# READ_ONLY=1
EOF
  chmod 600 "$ENV_FILE"
  echo "=================================================================="
  echo "Generated panel token (shown ONCE, put it in Caddy Panel as"
  echo "CADDY_ADMIN_TOKEN; only its hash is stored on this host):"
  grep -A1 'shown once' <<<"$GEN_OUTPUT" | tail -1
  echo "=================================================================="
else
  echo "Existing config kept: $ENV_FILE"
fi

install -m 0644 "$SRC_DIR/lxc/caddy-admin-guard.service" \
  /etc/systemd/system/caddy-admin-guard.service
systemctl daemon-reload
systemctl enable caddy-admin-guard >/dev/null
systemctl restart caddy-admin-guard
sleep 1
systemctl --no-pager --lines=5 status caddy-admin-guard || true
echo
echo "TLS fingerprint (pin it in the client as CADDY_ADMIN_TLS_FINGERPRINT):"
journalctl -u caddy-admin-guard -n 20 --no-pager 2>/dev/null \
  | grep -o 'fingerprint: [0-9A-F:]*' | tail -1 || true
echo "Done. Guard listens on :2020 (TLS), forwarding to 127.0.0.1:2019."
