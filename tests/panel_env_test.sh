#!/usr/bin/env bash
# Shell tests for lxc/panel-env.sh (panel env auto-population).
# Run: bash tests/panel_env_test.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0 FAIL=0

ok() { # ok DESCRIPTION CONDITION...
  local desc=$1; shift
  if "$@"; then PASS=$((PASS + 1)); echo "ok - $desc"
  else FAIL=$((FAIL + 1)); echo "FAIL - $desc"; fi
}
eq() { [[ $1 == "$2" ]]; }
contains() { grep -qF "$2" "$1"; }
not_contains() { ! grep -qF "$2" "$1"; }

# Stub systemctl: logs calls, `cat caddy-panel` succeeds iff
# PANEL_UNIT_EXISTS=1.
mkdir -p "$TMP/bin"
cat >"$TMP/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$SYSTEMCTL_LOG"
if [[ $1 == cat ]]; then [[ ${PANEL_UNIT_EXISTS:-0} == 1 ]]; exit $?; fi
exit 0
EOF
chmod +x "$TMP/bin/systemctl"
export SYSTEMCTL_LOG="$TMP/systemctl.log"
export PATH="$TMP/bin:$PATH"

# Fake guard binary: deterministic gen-token.
cat >"$TMP/fake-guard" <<'EOF'
#!/usr/bin/env bash
# gen-token -name NAME -> token "tok-NAME-$$" hashed for real
name=default
while [[ $# -gt 0 ]]; do case $1 in -name) name=$2; shift 2;; *) shift;; esac; done
token="tok-$name-12345"
hash=$(printf '%s' "$token" | sha256sum | cut -d' ' -f1)
echo "Token (shown once, give this to the client):"
echo "  $token"
echo "Guard configuration (hash only, safe to store):"
echo "  TOKEN_HASH=$name:$hash"
EOF
chmod +x "$TMP/fake-guard"

# shellcheck source=lxc/panel-env.sh
source "$ROOT/lxc/panel-env.sh"

URL=https://127.0.0.1:2020
FP="AA:BB:CC:DD"

# --- fresh write preserves unrelated lines/comments ---------------
PANEL="$TMP/panel.env"
cat >"$PANEL" <<'EOF'
# panel config
ADMIN_PASSWORD_HASH=xyz
HOMELAB_DOMAIN=home.arpa

# keep me
PIHOLE_URL=http://192.168.1.2
EOF
chmod 644 "$PANEL"
OUT=$(sync_panel_env "$PANEL" "$URL" "fresh-token" "$FP")
ok "fresh: URL written" eq "$(env_get "$PANEL" CADDY_ADMIN_URL)" "$URL"
ok "fresh: token written" eq "$(env_get "$PANEL" CADDY_ADMIN_TOKEN)" "fresh-token"
ok "fresh: fingerprint written" eq "$(env_get "$PANEL" CADDY_ADMIN_TLS_FINGERPRINT)" "$FP"
ok "fresh: unrelated line preserved" contains "$PANEL" "HOMELAB_DOMAIN=home.arpa"
ok "fresh: comment preserved" contains "$PANEL" "# keep me"
ok "fresh: mode 600" eq "$(stat -c %a "$PANEL")" "600"
ok "fresh: backup created" test -f "$PANEL.bak"
ok "fresh: backup mode 600" eq "$(stat -c %a "$PANEL.bak")" "600"
ok "fresh: token not printed" bash -c "! grep -qF fresh-token <<<\"\$0\"" "$OUT"

# --- idempotent re-run: no diff, no restart -----------------------
export PANEL_UNIT_EXISTS=1
: >"$SYSTEMCTL_LOG"
BEFORE=$(sha256sum "$PANEL")
OUT=$(sync_panel_env "$PANEL" "$URL" "fresh-token" "$FP")
ok "idempotent: file unchanged" eq "$BEFORE" "$(sha256sum "$PANEL")"
ok "idempotent: no panel restart" not_contains "$SYSTEMCTL_LOG" "restart caddy-panel"
ok "idempotent: reports unchanged" bash -c "grep -q 'not restarted' <<<\"\$0\"" "$OUT"

# --- changed env restarts existing panel service ------------------
: >"$SYSTEMCTL_LOG"
sync_panel_env "$PANEL" "$URL" "fresh-token" "EE:FF:00:11" >/dev/null
ok "changed: fingerprint updated" eq "$(env_get "$PANEL" CADDY_ADMIN_TLS_FINGERPRINT)" "EE:FF:00:11"
ok "changed: panel restarted" contains "$SYSTEMCTL_LOG" "restart caddy-panel"

# --- upgrade keep-token: empty token leaves existing --------------
sync_panel_env "$PANEL" "$URL" "" "$FP" >/dev/null
ok "upgrade keep: token untouched" eq "$(env_get "$PANEL" CADDY_ADMIN_TOKEN)" "fresh-token"
ok "upgrade keep: fingerprint restored" eq "$(env_get "$PANEL" CADDY_ADMIN_TLS_FINGERPRINT)" "$FP"
TOK=$(ensure_panel_token "$PANEL" "$TMP/guard.env" "$TMP/fake-guard" 1 "")
ok "upgrade keep: ensure returns empty (no new token)" eq "$TOK" ""

# --- upgrade missing token: generates new named token -------------
GUARD="$TMP/guard.env"
OLD_HASH=$(printf 'old-token' | sha256sum | cut -d' ' -f1)
cat >"$GUARD" <<EOF
LISTEN_ADDR=:2020
TOKEN_HASH=panel:$OLD_HASH
TLS_CERT=$TMP/cert.pem
EOF
PANEL2="$TMP/panel2.env"
echo "HOMELAB_DOMAIN=home.arpa" >"$PANEL2"
TOK=$(ensure_panel_token "$PANEL2" "$GUARD" "$TMP/fake-guard" 1 "")
ok "missing token: new token generated" eq "$TOK" "tok-panel-2-12345"
ok "missing token: unique name panel-2 (panel taken)" \
  contains "$GUARD" "panel-2:$(printf '%s' "$TOK" | sha256sum | cut -d' ' -f1)"
ok "missing token: old hash kept alongside" contains "$GUARD" "panel:$OLD_HASH"
sync_panel_env "$PANEL2" "$URL" "$TOK" "$FP" >/dev/null
ok "missing token: written to panel env" eq "$(env_get "$PANEL2" CADDY_ADMIN_TOKEN)" "$TOK"

# --- opt-out: write=0 generates nothing, file untouched -----------
PANEL3="$TMP/panel3.env"
echo "HOMELAB_DOMAIN=home.arpa" >"$PANEL3"
BEFORE=$(sha256sum "$PANEL3")
TOK=$(ensure_panel_token "$PANEL3" "$GUARD" "$TMP/fake-guard" 0 "")
ok "opt-out: no token generated" eq "$TOK" ""
ok "opt-out: panel env untouched" eq "$BEFORE" "$(sha256sum "$PANEL3")"
ok "opt-out: guard config untouched" not_contains "$GUARD" "panel-3"

# --- listen addr -> panel URL -------------------------------------
ok "url: wildcard :2020" eq "$(listen_to_panel_url :2020)" "https://127.0.0.1:2020"
ok "url: 0.0.0.0" eq "$(listen_to_panel_url 0.0.0.0:2020)" "https://127.0.0.1:2020"
ok "url: specific IP kept" eq "$(listen_to_panel_url 192.168.1.10:2021)" "https://192.168.1.10:2021"
ok "url: loopback kept" eq "$(listen_to_panel_url 127.0.0.1:2020)" "https://127.0.0.1:2020"

# --- uninstall: matching values removed ---------------------------
# PANEL2 token hash is in GUARD; URL/FP match.
panel_env_remove_matching "$PANEL2" "$URL" "$FP" "$GUARD"
ok "uninstall match: changed" eq "$PANEL_ENV_CHANGED" "1"
ok "uninstall match: URL gone" eq "$(env_get "$PANEL2" CADDY_ADMIN_URL)" ""
ok "uninstall match: token gone" eq "$(env_get "$PANEL2" CADDY_ADMIN_TOKEN)" ""
ok "uninstall match: fingerprint gone" eq "$(env_get "$PANEL2" CADDY_ADMIN_TLS_FINGERPRINT)" ""
ok "uninstall match: unrelated kept" contains "$PANEL2" "HOMELAB_DOMAIN=home.arpa"

# --- uninstall: user-edited values kept ---------------------------
PANEL4="$TMP/panel4.env"
cat >"$PANEL4" <<EOF
CADDY_ADMIN_URL=https://other-host:2020
CADDY_ADMIN_TOKEN=user-edited-token
CADDY_ADMIN_TLS_FINGERPRINT=$FP
EOF
panel_env_remove_matching "$PANEL4" "$URL" "$FP" "$GUARD"
ok "uninstall mismatch: edited URL kept" \
  eq "$(env_get "$PANEL4" CADDY_ADMIN_URL)" "https://other-host:2020"
ok "uninstall mismatch: edited token kept" \
  eq "$(env_get "$PANEL4" CADDY_ADMIN_TOKEN)" "user-edited-token"
ok "uninstall mismatch: matching fingerprint removed" \
  eq "$(env_get "$PANEL4" CADDY_ADMIN_TLS_FINGERPRINT)" ""
ok "uninstall mismatch: kept vars reported" \
  bash -c "grep -q CADDY_ADMIN_URL <<<\"\$0\" && grep -q CADDY_ADMIN_TOKEN <<<\"\$0\"" "$PANEL_ENV_KEPT"

# --- cert fingerprint from real cert ------------------------------
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -days 1 -nodes \
  -subj /CN=test >/dev/null 2>&1
GOT=$(cert_fingerprint "$TMP/cert.pem")
WANT=$(openssl x509 -in "$TMP/cert.pem" -noout -fingerprint -sha256 | sed 's/^[^=]*=//')
ok "fingerprint: matches openssl" eq "$GOT" "$WANT"

echo
echo "$PASS passed, $FAIL failed"
[[ $FAIL == 0 ]]
