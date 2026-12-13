# caddy-admin-guard

[![Tests](https://github.com/AA-2109/caddy-admin-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/AA-2109/caddy-admin-guard/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) ![Go 1.27](https://img.shields.io/badge/go-1.27-blue.svg) [![Last commit](https://img.shields.io/github/last-commit/AA-2109/caddy-admin-guard)](https://github.com/AA-2109/caddy-admin-guard/commits/main)

Authenticated proxy for [Caddy](https://caddyserver.com)'s admin
API.

Caddy's admin API (`127.0.0.1:2019`) has **no authentication** —
anyone who can reach it can rewrite your entire Caddy
configuration. Management UIs that run in a separate container or
on another host therefore usually tell you to bind it to
`0.0.0.0:2019`, exposing it to every container on the network
(and, if you publish the port carelessly, your whole LAN).

caddy-admin-guard sits next to Caddy instead. It listens on the
network with TLS, requires a bearer token, enforces an endpoint
allowlist, rate-limits failed auth, audit-logs every request, and
forwards to the loopback admin API. Caddy's own configuration does
not change at all. Management tools — [Caddy
Panel](https://github.com/AA-2109/caddy-panel), scripts, other
UIs — can then live on another host and talk to the guard.

Single static Go binary, **standard library only**: no third-party
dependencies in a security component.

## How it compares

Caddy also has a native remote admin listener (`admin.remote`,
default `:2021`) with mutual TLS. That is the built-in option and
it works well if you are willing to run a small client-certificate
PKI: issue a cert per client, distribute keys, configure the
listener in Caddy's config. caddy-admin-guard is the token-based
alternative: no client certs, no Caddy config change, per-client
named tokens you can revoke individually, an endpoint allowlist
(the native listener exposes the full API), read-only mode, and an
audit log. If mTLS fits your setup, use the native listener; if
you want a token in an env file, use this.

## Quickstart

Build it (Go 1.27+, or download a release binary):

```bash
git clone https://github.com/AA-2109/caddy-admin-guard.git
cd caddy-admin-guard
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o caddy-admin-guard .
```

Generate a token:

```bash
caddy-admin-guard gen-token -name panel
# Token (shown once, give this to the client):
#   <token>
# Guard configuration (hash only, safe to store):
#   TOKEN_HASH=panel:<sha256hex>
```

Run the guard next to Caddy:

```bash
TOKEN_HASH=panel:<sha256hex> caddy-admin-guard
# caddy-admin-guard 0.1.0 listening on https://:2020 -> http://127.0.0.1:2019
# TLS certificate SHA-256 fingerprint: AA:BB:...
```

Call it:

```bash
curl -k -H "Authorization: Bearer <token>" https://<host>:2020/config/
```

`-k` skips verification for a first test; real clients should pin
the printed fingerprint (Caddy Panel:
`CADDY_ADMIN_TLS_FINGERPRINT`) or use a proper certificate via
`TLS_CERT`/`TLS_KEY`.

### LXC / systemd

```bash
git clone https://github.com/AA-2109/caddy-admin-guard.git
cd caddy-admin-guard
sudo bash lxc/install.sh
```

**Automatic [Caddy Panel](https://github.com/AA-2109/caddy-panel)
configuration:** if Caddy Panel is
installed on the same host (env file
`/etc/caddy-panel/caddy-panel.env`), the installer writes
`CADDY_ADMIN_URL`, `CADDY_ADMIN_TOKEN` and
`CADDY_ADMIN_TLS_FINGERPRINT` into it for you — no copying tokens
by hand. Details:

- Fresh install: the generated token goes straight into the panel
  env file (mode 600, one-time `.bak` backup) and is **not
  printed**. Other lines/comments in the file are preserved.
- Upgrade: an existing `CADDY_ADMIN_TOKEN` in the panel env is
  left untouched (only its hash is known guard-side); URL and
  fingerprint are refreshed. If the panel env has no token yet, a
  new named token (`panel`, `panel-2`, …) is generated, its hash
  added alongside the existing ones, and the plaintext written to
  the panel env.
- The panel service is restarted only if its env actually
  changed; idempotent re-runs change nothing and restart nothing.
- Opt out with `sudo bash lxc/install.sh --no-panel-env`, or point
  at a different file with `PANEL_ENV_FILE=/path/to/env`. With no
  panel env file (or opt-out), the three values are printed for
  manual configuration instead.
- `uninstall.sh` removes the three vars again, but only values
  that still match what the guard wrote (token checked by hash);
  values you edited by hand are left alone and reported. The
  panel then falls back to its default direct loopback connection.

Idempotent; re-running upgrades in place and keeps config, tokens
and certificate. The binary is replaced atomically with the
previous one kept as `.prev`; if the new binary fails to start,
the installer rolls back. A freshly generated token that could
not be delivered (restart failure, fingerprint unreadable) is
saved mode 600 in `/var/lib/caddy-admin-guard/INITIAL_PANEL_TOKEN`
instead of being lost. `sudo bash lxc/uninstall.sh [--purge]`
removes it; `--purge` also deletes config/state/certificate and
the one-time panel env `.bak` backup.

### Docker

See [`docker-compose.example.yml`](docker-compose.example.yml):
Caddy publishes `127.0.0.1:2019:2019` (loopback only), the guard
runs with host networking on `:2020`. The image is a static binary
in a scratch image. There is no shared env file in the Docker
setup, so set the panel's `CADDY_ADMIN_URL` / `CADDY_ADMIN_TOKEN`
/ `CADDY_ADMIN_TLS_FINGERPRINT` in your compose file manually
(token from `gen-token`, fingerprint from the guard's startup
log).

## Configuration

Environment variables (flags `-listen`, `-upstream`, `-tls-cert`,
`-tls-key`, `-audit-log`, `-allow-cidrs`, `-read-only` override):

| Variable | Default | Meaning |
|---|---|---|
| `LISTEN_ADDR` | `:2020` | Listen address (TLS) |
| `UPSTREAM` | `http://127.0.0.1:2019` | Caddy admin API base URL |
| `TOKEN_HASH` | — | `name:sha256hex` entries, comma-separated |
| `TOKEN_FILE` | — | File with the same format, one entry per line |
| `TLS_CERT` / `TLS_KEY` | `guard-cert.pem` / `guard-key.pem` | Generated self-signed if missing, persisted |
| `AUDIT_LOG` | `stdout` | Audit log path or `stdout` (journal). Under systemd, a file path must be inside `/var/lib/caddy-admin-guard/` — `ProtectSystem=strict` makes other paths unwritable and startup fails if the log cannot be opened |
| `ALLOW_CIDRS` | — | Source CIDR allowlist, e.g. `192.168.1.0/24` |
| `READ_ONLY` | off | Deny all config-mutating requests. Accepted: `1/true/yes/on`, `0/false/no/off`; anything else refuses startup (no fail-open on typos) |
| `MAX_BODY_MIB` | `10` | Request body cap |
| `MAX_CONCURRENT` | `64` | Concurrent request limit; excess gets `503` |

Multiple named tokens let each client have its own revocable
credential; the audit log records which token was used.

### Token rotation and revocation

```bash
# Issue a replacement (appends its hash to the guard env file):
sudo /opt/caddy-admin-guard/caddy-admin-guard add-token -name panel-2
sudo systemctl restart caddy-admin-guard
# Switch the client to the new token, then revoke the old one:
# remove its entry from TOKEN_HASH in
# /etc/caddy-admin-guard/guard.env (or its line in TOKEN_FILE)
# and restart the guard again.
```

`gen-token` only prints a hash for manual configuration;
`add-token` actually installs it. Duplicate names or hashes are
refused.

## Endpoint allowlist

Everything not listed is denied (`403`), including `/stop` and
`/debug/*` (pprof):

| Method | Path | Notes |
|---|---|---|
| GET | `/config`, `/config/*` | Read config |
| GET | `/id/*` | Read by ID |
| GET | `/reverse_proxy/upstreams` | Upstream health |
| POST | `/load` | Replace config; admin section inspected (below) |
| POST | `/adapt` | Adapt Caddyfile |
| POST/PATCH/PUT/DELETE | `/config/<path>` | Mutate config, except the exact `/config/admin` segment (`/config/administrator` is an ordinary key). Replacing the root (`/config`, `/config/`) is denied — use `/load` |
| GET | `/healthz` | Unauthenticated, returns only `ok`; still subject to `ALLOW_CIDRS` |

Everything else is denied, including HEAD and OPTIONS. In
`READ_ONLY` mode only the GET rows are allowed. Path traversal
and encoding tricks (`..`, `%2e`, `%2f`, `%5c`, `//`) are rejected
before the allowlist check.

**`/load` admin-section policy:** the body must be valid JSON.
The `admin` section must be absent, or contain only a loopback
`listen` (`localhost`/`127.0.0.0/8`/`::1`), `enforce_origin: true`,
and `origins` (which requires `enforce_origin: true`). Refused:
`admin.remote` (would open a second unguarded listener),
`listen: "off"`, wildcard/LAN/unix-socket listens,
`enforce_origin: false`, and any other admin key.

## Security properties

- Bearer tokens stored only as SHA-256 hashes; constant-time
  comparison; generic `401` body.
- The `Authorization` header is **never forwarded upstream** —
  important because Caddy versions before 2.11.3 logged it in
  clear text. `Origin`, `Cookie` and `X-Forwarded-*` are also
  stripped. The bearer scheme is case-insensitive; duplicate
  `Authorization` headers are rejected.
- The upstream `Host` header is set to the upstream's own address
  (`127.0.0.1:2019`): Caddy validates Host against its listen
  address as DNS-rebinding protection and would otherwise `403`.
- Failed-auth lockout per source IP: 5 failures → 5 minutes,
  escalating to 1 hour, with accurate `Retry-After`; failures
  decay and escalation resets after a clean hour, and tracked
  IPs are pruned/bounded.
- Optional source CIDR allowlist (including `/healthz`), body
  size cap, concurrency limit, header/read/write timeouts.
- Structured JSON audit log: time, source IP, token name, method,
  path, status, duration. Never bodies, never tokens.
- TLS 1.2+, self-signed cert generated on first run (SANs include
  hostname and LAN IPs) with the fingerprint printed for pinning,
  or bring your own cert. Expired self-signed pairs regenerate;
  CA-issued certs are never overwritten.

## Limitations

- `UPSTREAM` must be a plain `http://` (or publicly-trusted
  `https://`) admin API. An https upstream with a self-signed
  certificate is not supported (no pin/insecure option — the
  upstream is expected on loopback), and a unix-socket admin API
  (`admin unix//...`) is not supported.
- A token holder is a Caddy admin; the allowlist limits accidents,
  not a stolen token. See [docs/SECURITY.md](docs/SECURITY.md).

Threat model and limitations: [docs/SECURITY.md](docs/SECURITY.md).

## Development

```bash
go test -race ./...
go vet ./...
bash tests/panel_env_test.sh   # installer panel-env logic
shellcheck lxc/*.sh tests/panel_env_test.sh
```

Standard library only; `go.mod` has no dependencies.

## Related

- [Caddy Panel](https://github.com/AA-2109/caddy-panel) — web
  admin UI for Caddy with safe Caddyfile editing and Pi-hole DNS
  sync. It speaks to this guard natively
  (`CADDY_ADMIN_TOKEN` + TLS fingerprint pinning), and the guard
  installer auto-configures it on the same host.

## License

MIT. Not affiliated with or endorsed by the Caddy project.
