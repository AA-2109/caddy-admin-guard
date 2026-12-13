# Changelog

## 0.1.0 — unreleased

First release. Authenticated proxy for Caddy's admin API:

- TLS listener next to Caddy, forwards to the loopback admin API
  (`127.0.0.1:2019`) with `Authorization` stripped and `Host`
  rewritten for Caddy's Host check. No Caddy config change.
- Named bearer tokens, SHA-256 hashes only at rest, constant-time
  comparison, generic `401`. `gen-token` prints a hash;
  `add-token` appends one to the guard env file (rotation/recovery).
- Endpoint allowlist: read config, `/load`, `/adapt`, config
  mutations except the exact `/config/admin` segment; `/stop`,
  `/debug/*`, HEAD/OPTIONS and root config replacement denied.
  `POST /load` admin sections are inspected: only loopback
  `admin.listen` with origin enforcement may pass — `admin.remote`,
  `listen: "off"`, disabled `enforce_origin` and unknown admin
  keys are refused.
- `READ_ONLY` mode (strictly parsed: a typo refuses startup),
  optional source CIDR allowlist (applies to `/healthz` too),
  per-IP failed-auth lockout with decay and escalation reset,
  concurrency limit, body cap, timeouts.
- Structured JSON audit log (token name, never the token).
- Self-signed TLS certificate generated/persisted atomically with
  LAN-IP SANs and fingerprint pinning; expired self-signed pairs
  regenerate, half-pairs recover, CA-issued certs are never
  overwritten.
- LXC/systemd installer: atomic binary replace with `.prev`
  rollback, hardened unit, and automatic Caddy Panel env
  population (`CADDY_ADMIN_URL` / `CADDY_ADMIN_TOKEN` /
  `CADDY_ADMIN_TLS_FINGERPRINT`) with token recovery file if
  delivery fails. Uninstall removes only guard-written values;
  `--purge` also removes the panel env backup.
- Docker image: static binary in scratch, non-root, state volume
  pre-owned by the runtime user.
- Go standard library only; zero dependencies.

Known unverified at 0.1.0: real Caddy binary end-to-end, Docker
image build/run, installer against live systemd. Hence 0.1.0,
not 1.0.0.
