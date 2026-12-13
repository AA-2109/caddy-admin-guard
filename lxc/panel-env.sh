# shellcheck shell=bash
# Shared helpers for populating Caddy Panel's env file from the
# guard installer/uninstaller. Sourced by install.sh/uninstall.sh;
# also sourced directly by tests/panel_env_test.sh.
#
# Panel env file: systemd EnvironmentFile, KEY=value lines.
# We manage exactly three keys and preserve everything else:
#   CADDY_ADMIN_URL, CADDY_ADMIN_TOKEN, CADDY_ADMIN_TLS_FINGERPRINT

export PANEL_ENV_DEFAULT=/etc/caddy-panel/caddy-panel.env

# env_get FILE KEY -> value of last KEY= line (systemd semantics:
# later lines win), empty if absent. Strips surrounding quotes.
env_get() {
  local file=$1 key=$2 line value=""
  [[ -f $file ]] || { printf ''; return 0; }
  while IFS= read -r line || [[ -n $line ]]; do
    case $line in
      "$key="*) value=${line#"$key="} ;;
    esac
  done <"$file"
  value=${value%\"}; value=${value#\"}
  value=${value%\'}; value=${value#\'}
  printf '%s' "$value"
}

# _env_rewrite FILE AWK_PROGRAM [awk vars...]
# Atomically rewrites FILE through awk, preserving mode 600.
# Sets ENV_REWRITE_CHANGED=1 if content actually changed; backs up
# the original to FILE.bak (mode 600) once, only on change.
_env_rewrite() {
  local file=$1 prog=$2; shift 2
  local dir tmp owner=""
  # Write through symlinks: replace the target, never the link.
  if [[ -L $file ]]; then
    file=$(readlink -f "$file")
  fi
  # Preserve ownership across the atomic replace (mode is forced
  # to 600: these files hold secrets).
  owner=$(stat -c '%u:%g' "$file" 2>/dev/null || true)
  dir=$(dirname "$file")
  tmp=$(mktemp "$dir/.panel-env.XXXXXX")
  # shellcheck disable=SC2064
  trap "rm -f '$tmp'" RETURN
  awk "$@" "$prog" "$file" >"$tmp"
  if cmp -s "$file" "$tmp"; then
    ENV_REWRITE_CHANGED=0
    rm -f "$tmp"
    trap - RETURN
    return 0
  fi
  if [[ ! -e $file.bak ]]; then
    install -m 600 "$file" "$file.bak"
  fi
  chmod 600 "$tmp"
  if [[ -n $owner ]]; then
    chown "$owner" "$tmp" 2>/dev/null || true
  fi
  mv -f "$tmp" "$file"
  trap - RETURN
  ENV_REWRITE_CHANGED=1
}

# panel_env_upsert FILE URL TOKEN FINGERPRINT
# Upserts the three guard vars. Empty TOKEN means "leave the
# existing CADDY_ADMIN_TOKEN line untouched" (upgrade where only
# the hash is known); it is an error if no token line exists then.
# Sets PANEL_ENV_CHANGED=1/0.
panel_env_upsert() {
  local file=$1 url=$2 token=$3 fingerprint=$4
  if [[ -z $fingerprint ]]; then
    # Never overwrite a good pin with an empty value: that would
    # silently un-pin the panel's TLS verification.
    echo "panel_env_upsert: empty fingerprint; refusing to update $file" >&2
    return 1
  fi
  if [[ -z $token && -z $(env_get "$file" CADDY_ADMIN_TOKEN) ]]; then
    echo "panel_env_upsert: no token given and none in $file" >&2
    return 1
  fi
  _env_rewrite "$file" '
    BEGIN { seen_url=0; seen_tok=0; seen_fp=0 }
    /^CADDY_ADMIN_URL=/            { print "CADDY_ADMIN_URL=" url; seen_url=1; next }
    /^CADDY_ADMIN_TOKEN=/          { if (token != "") print "CADDY_ADMIN_TOKEN=" token; else print; seen_tok=1; next }
    /^CADDY_ADMIN_TLS_FINGERPRINT=/ { print "CADDY_ADMIN_TLS_FINGERPRINT=" fp; seen_fp=1; next }
    { print }
    END {
      if (!seen_url) print "CADDY_ADMIN_URL=" url
      if (!seen_tok && token != "") print "CADDY_ADMIN_TOKEN=" token
      if (!seen_fp) print "CADDY_ADMIN_TLS_FINGERPRINT=" fp
    }' -v url="$url" -v token="$token" -v fp="$fingerprint"
  PANEL_ENV_CHANGED=$ENV_REWRITE_CHANGED
}

# panel_env_remove_matching FILE URL FINGERPRINT GUARD_ENV_FILE
# Removes each of the three vars only if its current value still
# matches what the guard wrote: URL and fingerprint by equality,
# token by SHA-256 matching one of the guard's token hashes.
# User-edited values are left alone and reported.
# Sets PANEL_ENV_CHANGED=1/0, PANEL_ENV_KEPT="KEY ..." for kept vars.
panel_env_remove_matching() {
  local file=$1 url=$2 fingerprint=$3 guard_env=$4
  PANEL_ENV_CHANGED=0
  PANEL_ENV_KEPT=""
  [[ -f $file ]] || return 0
  local drop_url=0 drop_tok=0 drop_fp=0 cur
  cur=$(env_get "$file" CADDY_ADMIN_URL)
  if [[ -n $cur ]]; then
    if [[ $cur == "$url" ]]; then drop_url=1; else PANEL_ENV_KEPT+="CADDY_ADMIN_URL "; fi
  fi
  cur=$(env_get "$file" CADDY_ADMIN_TLS_FINGERPRINT)
  if [[ -n $cur ]]; then
    if [[ $cur == "$fingerprint" ]]; then drop_fp=1; else PANEL_ENV_KEPT+="CADDY_ADMIN_TLS_FINGERPRINT "; fi
  fi
  cur=$(env_get "$file" CADDY_ADMIN_TOKEN)
  if [[ -n $cur ]]; then
    if guard_token_hash_matches "$guard_env" "$cur"; then
      drop_tok=1
    else
      PANEL_ENV_KEPT+="CADDY_ADMIN_TOKEN "
    fi
  fi
  if [[ $drop_url == 0 && $drop_tok == 0 && $drop_fp == 0 ]]; then
    return 0
  fi
  _env_rewrite "$file" '
    /^CADDY_ADMIN_URL=/            { if (!drop_url) print; next }
    /^CADDY_ADMIN_TOKEN=/          { if (!drop_tok) print; next }
    /^CADDY_ADMIN_TLS_FINGERPRINT=/ { if (!drop_fp) print; next }
    { print }' -v drop_url="$drop_url" -v drop_tok="$drop_tok" -v drop_fp="$drop_fp"
  PANEL_ENV_CHANGED=$ENV_REWRITE_CHANGED
}

# guard_token_entries GUARD_ENV_FILE -> "name:hash" lines, from
# TOKEN_HASH and from TOKEN_FILE (if configured and readable), so
# uninstall matching and name-uniqueness see every token.
guard_token_entries() {
  local spec token_file
  spec=$(env_get "$1" TOKEN_HASH)
  if [[ -n $spec ]]; then
    tr ',' '\n' <<<"$spec" | sed 's/^ *//; s/ *$//' | grep -v '^$' || true
  fi
  token_file=$(env_get "$1" TOKEN_FILE)
  if [[ -n $token_file && -f $token_file ]]; then
    sed 's/^ *//; s/ *$//' "$token_file" | grep -v '^$' | grep -v '^#' || true
  fi
}

# guard_token_hash_matches GUARD_ENV_FILE PLAINTEXT_TOKEN
guard_token_hash_matches() {
  local hash entry
  hash=$(printf '%s' "$2" | sha256sum | cut -d' ' -f1)
  while IFS= read -r entry; do
    [[ ${entry##*:} == "$hash" ]] && return 0
  done < <(guard_token_entries "$1")
  return 1
}

# unique_token_name GUARD_ENV_FILE BASE -> BASE, BASE-2, BASE-3, ...
unique_token_name() {
  local names name=$2 n=2
  names=$(guard_token_entries "$1" | cut -d: -f1)
  while grep -qx "$name" <<<"$names"; do
    name="$2-$n"; n=$((n + 1))
  done
  printf '%s' "$name"
}

# guard_add_token_hash GUARD_ENV_FILE NAME HASH
# Appends NAME:HASH to the TOKEN_HASH line (creates it if absent),
# preserving the rest of the file. Atomic, mode 600.
guard_add_token_hash() {
  local file=$1 name=$2 hash=$3
  # sq is passed in because the awk program is single-quoted.
  # shellcheck disable=SC2016 # $0 etc. are awk's, not the shell's
  _env_rewrite "$file" '
    BEGIN { seen=0 }
    /^TOKEN_HASH=/ {
      seen=1
      line=$0
      # Quoted value: append inside the quotes, never after them.
      if (line ~ /^TOKEN_HASH=".*"$/) {
        sub(/"$/, "", line)
        if (line ~ /="$/) print line name ":" hash "\""
        else print line "," name ":" hash "\""
      } else if (match(line, "^TOKEN_HASH=" sq ".*" sq "$")) {
        line=substr(line, 1, length(line)-1)
        if (substr(line, length(line)) == "=") print line name ":" hash sq
        else print line "," name ":" hash sq
      } else if (line ~ /= *$/) print "TOKEN_HASH=" name ":" hash
      else print line "," name ":" hash
      next
    }
    { print }
    END { if (!seen) print "TOKEN_HASH=" name ":" hash }' \
    -v name="$name" -v hash="$hash" -v sq="'"
}

# listen_to_panel_url LISTEN_ADDR -> https://host:port for a
# same-host panel: wildcard binds become 127.0.0.1.
listen_to_panel_url() {
  local addr=$1 host port
  port=${addr##*:}
  host=${addr%:*}
  host=${host#[}; host=${host%]}
  case $host in
    ""|"0.0.0.0"|"::"|"*") host=127.0.0.1 ;;
  esac
  if [[ $host == *:* ]]; then host="[$host]"; fi
  printf 'https://%s:%s' "$host" "$port"
}

# cert_fingerprint CERT_PEM -> AA:BB:... SHA-256, empty on failure
cert_fingerprint() {
  [[ -f $1 ]] || return 0
  openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null \
    | sed 's/^[^=]*=//' || true
}

# maybe_restart_panel CHANGED
# Restarts caddy-panel only if its env changed and the unit exists.
maybe_restart_panel() {
  if [[ $1 != 1 ]]; then
    echo "Caddy Panel env unchanged; panel not restarted."
    return 0
  fi
  if systemctl cat caddy-panel >/dev/null 2>&1; then
    systemctl restart caddy-panel
    echo "Restarted caddy-panel to pick up the new admin API settings."
  else
    echo "Caddy Panel env updated; no caddy-panel service found to restart."
  fi
}

# ensure_panel_token PANEL_ENV GUARD_ENV BINARY WRITE_PANEL_ENV FRESH_TOKEN
# Echoes the plaintext token to write into the panel env (possibly
# empty = keep existing). Fresh install passes its just-generated
# token. On upgrade with no token in the panel env, mints a new
# uniquely-named token and adds its hash to the guard config
# (call before restarting the guard so the hash is active).
# With WRITE_PANEL_ENV=0 (opt-out / no panel env) generates
# nothing and echoes FRESH_TOKEN for manual printing.
ensure_panel_token() {
  local panel_env=$1 guard_env=$2 binary=$3 write=$4 fresh=$5
  if [[ -n $fresh || $write != 1 ]]; then
    printf '%s' "$fresh"
    return 0
  fi
  if [[ -n $(env_get "$panel_env" CADDY_ADMIN_TOKEN) ]]; then
    printf ''
    return 0
  fi
  local name gen_output hash token
  name=$(unique_token_name "$guard_env" panel)
  gen_output=$("$binary" gen-token -name "$name")
  hash=$(grep '^  TOKEN_HASH=' <<<"$gen_output" | sed 's/^.*://')
  token=$(grep -A1 'shown once' <<<"$gen_output" | tail -1 | sed 's/^  //')
  guard_add_token_hash "$guard_env" "$name" "$hash"
  echo "Panel env had no CADDY_ADMIN_TOKEN; generated token '$name' for it." >&2
  printf '%s' "$token"
}

# sync_panel_env PANEL_ENV URL TOKEN FINGERPRINT
# Upserts the three vars, reports (never prints the token), and
# restarts the panel only if the env actually changed.
sync_panel_env() {
  local panel_env=$1 url=$2 token=$3 fingerprint=$4
  if ! panel_env_upsert "$panel_env" "$url" "$token" "$fingerprint"; then
    echo "Panel env NOT updated (see above); existing values left as-is." >&2
    return 1
  fi
  if [[ -n $token ]]; then
    echo "Wrote CADDY_ADMIN_URL/CADDY_ADMIN_TOKEN/CADDY_ADMIN_TLS_FINGERPRINT"
    echo "to $panel_env (token not printed; backup: $panel_env.bak)."
  else
    echo "Updated CADDY_ADMIN_URL/CADDY_ADMIN_TLS_FINGERPRINT in $panel_env;"
    echo "existing CADDY_ADMIN_TOKEN left untouched."
  fi
  maybe_restart_panel "$PANEL_ENV_CHANGED"
}

# remove_panel_env_backup PANEL_ENV_FILE
# Deletes the one-time .bak (which contains the panel env as it
# was before the guard first wrote to it, secrets included).
# Called by uninstall.sh --purge.
remove_panel_env_backup() {
  local target=$1
  if [[ -L $target ]]; then
    target=$(readlink -f "$target")
  fi
  if [[ -e $target.bak ]]; then
    rm -f "$target.bak"
    echo "Removed panel env backup $target.bak."
  fi
}

# atomic_install_binary SRC DEST
# Installs SRC as DEST via temp file + rename in the same
# directory (never overwrites a running binary in place, so no
# ETXTBSY and no half-written executable). The previous binary
# is kept as DEST.prev for rollback.
atomic_install_binary() {
  local src=$1 dest=$2 dir tmp
  dir=$(dirname "$dest")
  mkdir -p "$dir"
  tmp=$(mktemp "$dir/.caddy-admin-guard.XXXXXX")
  install -m 0755 "$src" "$tmp"
  if [[ -e $dest ]]; then
    cp -a "$dest" "$dest.prev"
  fi
  mv -f "$tmp" "$dest"
}

# rollback_binary DEST
# Restores DEST.prev over DEST (atomically). Returns 1 if there
# is no previous binary.
rollback_binary() {
  local dest=$1 dir tmp
  [[ -e $dest.prev ]] || return 1
  dir=$(dirname "$dest")
  tmp=$(mktemp "$dir/.caddy-admin-guard.XXXXXX")
  install -m 0755 "$dest.prev" "$tmp"
  mv -f "$tmp" "$dest"
}
