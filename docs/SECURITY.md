# Security

## Threat model

Caddy's admin API is unauthenticated and total: whoever reaches it
owns the Caddy configuration. It must stay bound to loopback
(Caddy's default). caddy-admin-guard exists so that management
tools on other hosts/containers do not force you to change that.

The guard assumes:

- The guard host itself is trusted; the admin API is reachable
  only via loopback (or a loopback-only Docker port publish,
  `127.0.0.1:2019:2019`).
- Clients hold bearer tokens; a token holder is a Caddy admin.
  The allowlist limits accidents and blast radius (no `/stop`, no
  pprof, no rebinding the admin listener), it does not make a
  stolen token safe. Use `READ_ONLY` for monitoring-only clients
  and `ALLOW_CIDRS` to shrink who can even attempt auth.
- TLS protects the token in transit. With the generated
  self-signed certificate, clients must pin the SHA-256
  fingerprint printed at startup (Caddy Panel:
  `CADDY_ADMIN_TLS_FINGERPRINT`); skipping verification entirely
  (`-k` / insecure mode) allows a LAN man-in-the-middle to steal
  the token.

## Token handling

- Tokens are 256-bit random values from `gen-token`. Only their
  SHA-256 hashes are stored (`TOKEN_HASH`/`TOKEN_FILE`, env file
  mode 0600 in the LXC install).
- Comparison is constant-time; failure responses are generic.
- The `Authorization` header is stripped before proxying and never
  logged. This matters beyond hygiene: **Caddy versions before
  2.11.3 logged the `Authorization` header in clear text**, so
  forwarding it upstream would write your token into Caddy's logs.
- Named tokens (`panel:…`, `script:…`) are individually
  revocable: remove the entry and restart. The audit log records
  the token name, never the token.
- The LXC installer can write the panel's token directly into
  Caddy Panel's env file (`/etc/caddy-panel/caddy-panel.env`,
  mode 600, one-time `.bak` backup also mode 600) so it is never
  printed or copied by hand. The plaintext token then lives in
  the panel env file on the same host (mode 600) — the same trust
  level as the panel's other secrets there. Two transient copies
  can also exist: the one-time `caddy-panel.env.bak` backup of
  the panel env as it was before the guard first wrote to it
  (mode 600, removed by `uninstall.sh --purge`), and — only if
  token delivery failed during install — a mode-600 recovery
  file `/var/lib/caddy-admin-guard/INITIAL_PANEL_TOKEN`, deleted
  once the token is delivered. Guard-side only the hash is
  stored. Use `--no-panel-env` if you prefer to distribute the
  token yourself. Uninstall removes the vars only if they still
  match what the guard wrote (token verified by hash, including
  `TOKEN_FILE` tokens).

## Hardening included

- Endpoint allowlist (see README); everything else `403`.
- `POST /load` admin sections are inspected: only an absent
  admin section, or loopback `admin.listen` with origin
  enforcement, may pass. `admin.remote`, `listen: "off"`,
  wildcard/LAN/unix listens, `enforce_origin: false`, origins
  without enforcement, unknown admin keys and unparseable bodies
  are refused. Mutations of the exact `/config/admin` segment
  and root config replacement (`/config/`) are denied too: the
  guard will not help re-expose the raw API. This is accident
  prevention for trusted token holders, not a boundary against
  a stolen token.
- Path normalization rejects `..`, `.`, `//`, backslashes and
  percent-encoded separators before allowlist matching.
- Per-IP failed-auth lockout (5 → 5 min, escalating to 1 h,
  accurate `Retry-After`, failures decay and escalation resets
  after a clean hour, tracked IPs pruned/bounded), optional CIDR
  allowlist, 10 MiB body cap, concurrency limit, header/read/
  write/idle timeouts, TLS 1.2+. `READ_ONLY` is parsed strictly:
  an unrecognized value refuses startup rather than failing open.
- Upstream errors return a generic `502` without leaking the
  upstream address.
- `/healthz` is unauthenticated and returns only `ok` — no
  version or config information — and is still subject to the
  CIDR allowlist. `Origin`, `Cookie` and `X-Forwarded-*` are
  stripped upstream along with `Authorization`.
- systemd unit: dedicated user, `ProtectSystem=strict`,
  `NoNewPrivileges`, empty capability bounding set,
  `SystemCallFilter=@system-service`, `UMask=0077`, start limits,
  private tmp/devices, restricted address families. `AUDIT_LOG`
  file paths must live under the state directory (see README).
  Docker image: static binary in scratch, non-root, state volume
  pre-owned by the runtime user.

## Limitations

- Bearer tokens are shared secrets: no per-request signing, no
  expiry. Rotate by issuing a new named token, switching the
  client, then removing the old entry.
- Lockout state is in-memory; restarting the guard clears it.
- Upstream must be `http://` (expected loopback) or
  publicly-trusted `https://`; self-signed https upstreams and
  unix-socket admin APIs are not supported.
- The guard does not authenticate Caddy to the client beyond TLS
  (fingerprint pinning covers the self-signed case).
- Caddy's native `admin.remote` mTLS listener is the built-in
  alternative if you prefer client certificates; it exposes the
  full API without an allowlist or read-only mode.

## Reporting vulnerabilities

Please report vulnerabilities privately via GitHub private
vulnerability reporting (Security → Report a vulnerability) rather
than public issues. Include version, deployment method, and
reproduction steps; redact tokens and keys. This is a homelab
tool with no support SLA, but security reports are reviewed
promptly.
