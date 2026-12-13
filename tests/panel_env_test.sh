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


# --- empty fingerprint never overwrites a good pin ----------------
PANEL5="$TMP/panel5.env"
cat >"$PANEL5" <<EOF
CADDY_ADMIN_URL=$URL
CADDY_ADMIN_TOKEN=tok
CADDY_ADMIN_TLS_FINGERPRINT=$FP
EOF
BEFORE=$(sha256sum "$PANEL5")
if sync_panel_env "$PANEL5" "$URL" "" "" >/dev/null 2>&1; then
  ok "empty fp: sync fails" false
else
  ok "empty fp: sync fails" true
fi
ok "empty fp: pin preserved" eq "$(env_get "$PANEL5" CADDY_ADMIN_TLS_FINGERPRINT)" "$FP"
ok "empty fp: file unchanged" eq "$BEFORE" "$(sha256sum "$PANEL5")"

# --- symlinked panel env: write through, link preserved -----------
TARGET="$TMP/real-panel.env"
echo "HOMELAB_DOMAIN=home.arpa" >"$TARGET"
LINK="$TMP/link-panel.env"
ln -s "$TARGET" "$LINK"
sync_panel_env "$LINK" "$URL" "link-token" "$FP" >/dev/null
ok "symlink: still a symlink" test -L "$LINK"
ok "symlink: target updated" eq "$(env_get "$TARGET" CADDY_ADMIN_TOKEN)" "link-token"
ok "symlink: backup next to target" test -f "$TARGET.bak"

# --- ownership preserved across rewrite ---------------------------
PANEL6="$TMP/panel6.env"
echo "HOMELAB_DOMAIN=home.arpa" >"$PANEL6"
OWNER_BEFORE=$(stat -c '%u:%g' "$PANEL6")
sync_panel_env "$PANEL6" "$URL" "tok" "$FP" >/dev/null
ok "ownership: preserved" eq "$(stat -c '%u:%g' "$PANEL6")" "$OWNER_BEFORE"

# --- quoted TOKEN_HASH append -------------------------------------
GUARDQ="$TMP/guard-quoted.env"
printf 'TOKEN_HASH="panel:%s"\n' "$OLD_HASH" >"$GUARDQ"
NEW_HASH=$(printf 'new-token' | sha256sum | cut -d' ' -f1)
guard_add_token_hash "$GUARDQ" script "$NEW_HASH"
ok "quoted hash: appended inside quotes" \
  contains "$GUARDQ" "TOKEN_HASH=\"panel:$OLD_HASH,script:$NEW_HASH\""
GUARDQ2="$TMP/guard-squoted.env"
printf "TOKEN_HASH='panel:%s'\n" "$OLD_HASH" >"$GUARDQ2"
guard_add_token_hash "$GUARDQ2" script "$NEW_HASH"
ok "single-quoted hash: appended inside quotes" \
  contains "$GUARDQ2" "TOKEN_HASH='panel:$OLD_HASH,script:$NEW_HASH'"

# --- TOKEN_FILE tokens visible to uninstall matching --------------
TOKENFILE="$TMP/tokens.txt"
FILE_TOKEN="file-token-123"
FILE_HASH=$(printf '%s' "$FILE_TOKEN" | sha256sum | cut -d' ' -f1)
echo "fromfile:$FILE_HASH" >"$TOKENFILE"
GUARDF="$TMP/guard-file.env"
cat >"$GUARDF" <<EOF
TOKEN_FILE=$TOKENFILE
EOF
ok "token_file: hash matches" guard_token_hash_matches "$GUARDF" "$FILE_TOKEN"
ok "token_file: name considered for uniqueness" \
  eq "$(unique_token_name "$GUARDF" fromfile)" "fromfile-2"
PANEL7="$TMP/panel7.env"
cat >"$PANEL7" <<EOF
CADDY_ADMIN_URL=$URL
CADDY_ADMIN_TOKEN=$FILE_TOKEN
CADDY_ADMIN_TLS_FINGERPRINT=$FP
EOF
panel_env_remove_matching "$PANEL7" "$URL" "$FP" "$GUARDF"
ok "token_file: uninstall removes token" eq "$(env_get "$PANEL7" CADDY_ADMIN_TOKEN)" ""

# --- .bak removal on purge ----------------------------------------
ok "bak: exists before purge" test -f "$PANEL.bak"
remove_panel_env_backup "$PANEL" >/dev/null
ok "bak: removed" bash -c "test ! -e '$PANEL.bak'"

# --- atomic binary install + rollback -----------------------------
BINDIR="$TMP/bin-install"
mkdir -p "$BINDIR"
echo "v1" >"$TMP/binary-v1"; chmod +x "$TMP/binary-v1"
echo "v2" >"$TMP/binary-v2"; chmod +x "$TMP/binary-v2"
atomic_install_binary "$TMP/binary-v1" "$BINDIR/guard"
ok "atomic: v1 installed" eq "$(cat "$BINDIR/guard")" "v1"
atomic_install_binary "$TMP/binary-v2" "$BINDIR/guard"
ok "atomic: v2 installed" eq "$(cat "$BINDIR/guard")" "v2"
ok "atomic: prev kept" eq "$(cat "$BINDIR/guard.prev")" "v1"
ok "atomic: executable" test -x "$BINDIR/guard"
rollback_binary "$BINDIR/guard"
ok "rollback: v1 restored" eq "$(cat "$BINDIR/guard")" "v1"
if rollback_binary "$BINDIR/nonexistent"; then
  ok "rollback: no prev fails" false
else
  ok "rollback: no prev fails" true
fi

echo
echo "$PASS passed, $FAIL failed"
[[ $FAIL == 0 ]]
