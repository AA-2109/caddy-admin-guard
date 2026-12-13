# caddy-admin-guard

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
# caddy-admin-guard 1.0.0 listening on https://:2020 -> http://127.0.0.1:2019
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

**Automatic Caddy Panel configuration:** if Caddy Panel is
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
and certificate. `sudo bash lxc/uninstall.sh [--purge]` removes it.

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
| `AUDIT_LOG` | `stdout` | Audit log path or `stdout` |
| `ALLOW_CIDRS` | — | Source CIDR allowlist, e.g. `192.168.1.0/24` |
| `READ_ONLY` | off | Deny all config-mutating requests |
| `MAX_BODY_MIB` | `10` | Request body cap |

Multiple named tokens let each client have its own revocable
credential; the audit log records which token was used.

## Endpoint allowlist

Everything not listed is denied (`403`), including `/stop` and
`/debug/*` (pprof):

| Method | Path | Notes |
|---|---|---|
| GET | `/config`, `/config/*` | Read config |
| GET | `/id/*` | Read by ID |
| GET | `/reverse_proxy/upstreams` | Upstream health |
| POST | `/load` | Replace config; refused if it rebinds `admin.listen` beyond loopback |
| POST | `/adapt` | Adapt Caddyfile |
| POST/PATCH/PUT/DELETE | `/config/*` | Mutate config, except `/config/admin*` |
| GET | `/healthz` | Unauthenticated, returns only `ok` |

In `READ_ONLY` mode only the GET rows are allowed. Path traversal
and encoding tricks (`..`, `%2e`, `%2f`, `%5c`, `//`) are rejected
before the allowlist check.

## Security properties

- Bearer tokens stored only as SHA-256 hashes; constant-time
  comparison; generic `401` body.
- The `Authorization` header is **never forwarded upstream** —
  important because Caddy versions before 2.11.3 logged it in
  clear text.
- The upstream `Host` header is set to the upstream's own address
  (`127.0.0.1:2019`): Caddy validates Host against its listen
  address as DNS-rebinding protection and would otherwise `403`.
- Failed-auth lockout per source IP: 5 failures → 5 minutes,
  escalating to 1 hour.
- Optional source CIDR allowlist, body size cap, header/read/write
  timeouts.
- Structured JSON audit log: time, source IP, token name, method,
  path, status, duration. Never bodies, never tokens.
- TLS 1.2+, self-signed cert generated on first run with the
  fingerprint printed for pinning, or bring your own cert.

Threat model and limitations: [docs/SECURITY.md](docs/SECURITY.md).

## Development

```bash
go test -race ./...
go vet ./...
bash tests/panel_env_test.sh   # installer panel-env logic
shellcheck lxc/*.sh tests/panel_env_test.sh
```

Standard library only; `go.mod` has no dependencies.

## License

MIT. Not affiliated with or endorsed by the Caddy project.
