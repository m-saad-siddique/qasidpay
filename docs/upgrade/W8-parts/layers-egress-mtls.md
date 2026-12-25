# W8 layers — egress allowlist (item 4) and database mTLS (item 5)

## What we found first (attack before the fix)
`docs/evidence/W8-redteam-layers-egress-baseline.txt`: `web` sat on the non-internal `edge`
network, so a compromised web process could open `1.1.1.1:443` / `example.com:443` (open)
— data exfiltration and SSRF to anywhere. `jobs` (which delivers merchant webhooks) was on
`internal` only, so it had **no** way out: live webhooks to real merchant hosts could not work at
all. Postgres had `ssl=off`; every app connection (web/jobs via PgBouncer, relayer direct) was
plaintext SCRAM on the Docker network, and a peer with a stolen password could log in.

## Network design (after)

```
 internet ──► 127.0.0.1:8443 ─► caddy ──(dmz, internal)──► web:3000
                                  │edge
 redteam box ─ edge + internal    │
                                  ▼
  internal (internal: true, no route out): web jobs chain-relayer db pgbouncer vault redis banksim ...
        │ jobs / chain-relayer ──CONNECT host:443──► egress:8888 ──(egress net)──► merchant https endpoint
        └ db:5432 / pgbouncer:6432: TLS 1.3 + client certificate from the internal CA + SCRAM
```

* `web` left `edge`; Caddy reaches it on the new `dmz` network (`internal: true`). web now has
  no route and no public DNS (`ENETUNREACH`, `ResolutionError`).
* `egress` (deploy/egress/proxy.rb) is the **only** app-side container on a non-internal network.
  It runs the existing `qasidpay-app` image with plain Ruby stdlib (no new image pulled, no
  secrets, no AppRole, read-only, `cap_drop: ALL`, 96 MB, 256 pids).

## Egress proxy (smokescreen model)
Rules, in order: CONNECT only (plain-HTTP forward proxying → 405) · ports 443/8443 only ·
`EGRESS_DENY` / `EGRESS_ALLOW` host-suffix lists (allow empty = any public host, because merchants
choose their webhook hosts) · the proxy resolves the name itself and refuses if **any** answer is
private, loopback, link-local/metadata (169.254.169.254, fd00:ec2::254), CGNAT, reserved or an
IPv4-embedding IPv6 form (the exact list of `SafeHttp::BLOCKED`; a test fails if they drift) ·
only `EGRESS_CLIENTS` (jobs, chain-relayer — compose names re-resolved every 15 s) may open a
tunnel · it connects to the IP it vetted (no second lookup → no DNS rebinding). Limits: 64 tunnels,
5 s for the request head (slowloris), 3 s connect, 30 s idle, 120 s and 2 MiB per direction.
One JSON log line per decision (`egress.tunnel|denied|error`, host/port/ip/status/bytes), never bodies.

`SafeHttp` (shared, additive): when `EGRESS_PROXY` is set, live/merchant deliveries tunnel
through it (Net::HTTP proxy CONNECT; TLS and certificate verification stay end-to-end with the
merchant). Only the sandbox bank hook (`WEBHOOK_TEST_ALLOWLIST`, on the internal network) is
direct. Plain `http://` never leaves via the proxy. Its own vetting stays (defence in depth); a
name that Docker cannot resolve (no public DNS inside) is handed to the proxy, which is the
resolver of record; names Docker *does* resolve (db, vault, …) and IP literals are still refused
by SafeHttp itself.

Why not tinyproxy/squid: their allowlists match host names, not the resolved address, so a public
name pointing at 127.0.0.1 / 169.254.169.254 (DNS rebinding, `localtest.me`, `*.nip.io`) passes.
Smokescreen itself would need a Go toolchain image (~800 MB) on a tight disk; the 200-line Ruby
proxy implements the same decision procedure and reuses an image we already have.

## Database mTLS
* **Internal CA in OpenBao's PKI engine** (`bin/dlock bin/vault-init tls`, additive to W1's
  script): EC P-256 root "QasidPay Internal CA" generated inside the vault (key never exported),
  10 years. Public cert: `deploy/tls/qasidpay-internal-ca.crt` (sha256 2D:2E:C9:3C…:A1:6E).
  One issuing role per identity (`pg-server`→`db`, `pgbouncer-server`→`pgbouncer`,
  `pg-client-{app,migrator,ci,pgbouncer}`→ exactly that DB user as CN, client-auth only, max 30 d);
  each AppRole policy may call only its own `pki/issue/<role>`.
* **Postgres**: `deploy/postgres/start.sh` turns on `ssl=on`, `ssl_min_protocol_version=TLSv1.3`,
  `ssl_ca_file` and the strict `deploy/postgres/pg_hba.tls.conf` when the server cert exists in
  the `pgtls` volume (written by vault-init through a pipe — the key never touches the host disk;
  re-run = renew + `pg_reload_conf()`, no restart). Every network connection: `hostssl …
  scram-sha-256 clientcert=verify-ca`; `hostnossl … reject`. Two factors per connection: a
  CA-issued certificate AND the role's SCRAM password. (verify-ca, not verify-full, because
  PgBouncer logs in as the application role with its own cert; identities are still per-CN and
  visible in `pg_stat_ssl.client_dn`.) First boot without a cert falls back to TLS off so a fresh
  install can still bootstrap.
* **App processes** (`lib/secure_boot/db_tls.rb`, `DB_TLS=verify-full` in compose for web, jobs,
  relayer, migrate, ci): at boot each process gets its own 30-day client cert from the vault PKI,
  writes key/cert/CA to a 0600 tmpfs dir, and libpq connects with `sslmode=verify-full` (server
  cert must be ours AND name `db`/`pgbouncer`). A thread re-issues at 2/3 of the lifetime; libpq
  reads the files per new connection, so renewal needs no restart.
* **PgBouncer** (`PGB_TLS=1`, entrypoint additive): server cert for clients
  (`client_tls_sslmode=verify-full`: TLS 1.3 + client cert required) and client cert towards db
  (`server_tls_sslmode=verify-full`); a background loop re-issues every 10 days and SIGHUPs.

Result (`pg_stat_ssl`, after the switch): every network backend is TLSv1.3 with a client DN —
`qasidpay_app /CN=qasidpay_pgbouncer` (43, pooled), `qasidpay_app /CN=qasidpay_app` (relayer, direct),
`qasidpay_pgbouncer /CN=qasidpay_pgbouncer` (auth_query).

### Cost (A/B on a scratch Postgres, same container pair, `docs/evidence/W8-redteam-layers-egress-tls-bench.json`)
Host load 16–17 during the run (above the < 6 rule), so only the relative numbers count:
connect 19 ms → 28 ms (+~45 %; amortised — Rails pools and PgBouncer keep connections for an
hour), `SELECT 1` round trip ~360 µs → ~525 µs, 16 KiB result ~950 µs → ~1040 µs. Re-measure
with `bin/dlock bin/perf-check` on a quiet host before claiming p95 numbers.

### Not done, and why
* **app → vault TLS**: every container's `VAULT_ADDR`, the vault healthcheck, PgBouncer's curl
  login and `bin/vault-init` (which administers through the plain loopback listener 8210) would
  change at once, and the vault itself would need a cert before it is unsealed (a bootstrapping
  CA outside the vault). Doable as a separate change window; the vault listener stays on the
  internet-less `internal` network with AppRole tokens bound to its CIDR.
* **Caddy → web TLS**: web is now reachable only on `dmz` (Caddy) and `internal`; Puma TLS would
  need a cert path in the read-only image plus a renewal story — lower value than the DB path,
  which carries every password hash, PAN ciphertext and ledger row.
* `banksim` and `jaeger` stay on `edge` (they publish UI ports); neither holds app secrets.

## Attacks (all PASS — `docs/evidence/W8-redteam-layers-egress-attacks.{json,txt}`)
Library `redteam/lib/layers_egress.rb` → `RT::Layers.egress(suite)`; oracle snippet
`redteam/checks/layers_egress.part.rb` (sets `out[:egress]`, `out[:db_tls]` inside web).

| id | attack | result |
|---|---|---|
| ly-e01 | CONNECT to 169.254.169.254:80/443 | 403 (port / metadata range) |
| ly-e02 | CONNECT to db:5432, vault:8200, redis, web:3000, validator 10.77.0.11, 127.0.0.1, 172.21.0.1 | all 403 |
| ly-e03 | names resolving to private/metadata (localtest.me, *.nip.io) | 403 after the proxy's own lookup |
| ly-e04 | IPv6 metadata / loopback / v4-mapped literals | 403 |
| ly-e05 | plain-HTTP proxying; CONNECT to :80/:22/:25 | 405 / 403 |
| ly-e06 | non-client peer (like a compromised web) to a public host | 403 "may not use egress" |
| ly-e07 | slowloris on the proxy | closed after 5.0 s (408) |
| ly-t01 | Postgres without TLS, stolen password | `pg_hba rejects … no encryption` |
| ly-t02 | TLS without client cert | `connection requires a valid client certificate` |
| ly-t03 | forged self-signed client cert CN=qasidpay_app | TLS alert unknown ca |
| ly-t04 | PgBouncer plain / TLS without cert | `SSL required` / alert certificate required |

In-container proof (`docs/evidence/W8-redteam-layers-egress-incontainer.txt`): web and jobs get
`ENETUNREACH` for 1.1.1.1 and 169.254.169.254; through the proxy jobs gets `200` for example.com:443
and 403 for everything private; web gets 403 for every target.

Tests: `test/services/w8/layers_egress_test.rb` (policy table, IP-list parity with SafeHttp, real
tunnel + denial with log line, SafeHttp CONNECT path with a fake proxy, DNS deferral, direct
sandbox hook).

## References
Stripe smokescreen (egress proxy that vets resolved IPs, role-based ACLs); OWASP SSRF Prevention
Cheat Sheet / ASVS 5.0 V1.3; NIST SP 800-207 (zero trust: authenticate every connection, no
implicit trust from network location); PCI DSS v4.0.1 1.3.2 / 1.4.x (restrict outbound traffic
from the CDE to what is necessary) and 4.2 / 8.3 (strong cryptography + strong authentication on
connections); CIS Docker Benchmark 5.x (read-only rootfs, no capabilities, separate networks);
PostgreSQL 17 docs §20.1 (`hostssl`/`hostnossl`) and §20.12 (`clientcert=verify-ca|verify-full`);
PgBouncer `client_tls_sslmode` / `server_tls_sslmode`; HashiCorp/OpenBao PKI secrets engine
(short-lived certs, CA key non-exportable).

## How to run / renew
* `bin/dlock bin/vault-init tls` — create/renew the CA roles and the Postgres server cert.
* `docker compose logs egress` — decisions; `EGRESS_ALLOW=hooks.partner.pk docker compose up -d egress` to pin destinations.
* `docker compose exec db psql -U qasidpay -c "select usename, ssl, version, client_dn from pg_stat_activity join pg_stat_ssl using (pid) where client_addr is not null"`.
