# W1 — Security & vault

What was built, why it is built that way, and how to check it. Evidence files are in
`docs/evidence/W1-*`.

## 1. Secrets vault (OpenBao 2.7.4)

- **Service** `vault` in `compose.yaml`: official `openbao/openbao:2.7.4` image (80 MB), raft storage,
  256 MB memory limit, read-only root fs, all capabilities dropped, `internal` network only.
  Config: `deploy/openbao/qasidpay.hcl`. Audit device declared in config (`/openbao/logs/audit.log`).
- **No secrets in env, compose or image.** Each workload has its own AppRole and policy
  (`deploy/openbao/policies/*.hcl`): `app` (web+jobs), `migrator`, `banksim`, `ci`, `chain` (W2).
  Docker mounts the role's `role_id`+`secret_id` file at `/run/secrets/vault_approle`. Tokens live 1 h
  (max 4 h); secret_ids and tokens are **bound to the Docker internal subnet** (a stolen secret_id is
  useless elsewhere).
- **Boot:** `lib/secure_boot/secrets.rb` logs in and reads the role's KV path before `database.yml`,
  `secret_key_base` or any initializer runs (`config/application.rb`). Values stay in process memory,
  never copied to `ENV`. Production refuses to boot without the vault.
- **KV layout:** `secret/qasidpay/app` (secret_key_base, AR Encryption keys, bank API key + callback
  HMAC secret (+previous), runtime DB credentials, transit key name), `secret/qasidpay/db-migrator`,
  `secret/qasidpay/db-admin` (break-glass superuser, no workload can read it), `secret/banksim` (the
  bank's own copy), `secret/qasidpay/ci`, `secret/qasidpay/chain` (placeholder for W2; signing should use
  transit key `qasidpay-chain`, ed25519, private key never leaves the vault).
- **Transit / envelope encryption for card PANs** (`app/services/pan_vault.rb`): per-card AES-256 data
  key from `transit/datakey`; PAN encrypted locally with AES-256-GCM (+AAD); only the **wrapped** data
  key is stored. The KEK `qasidpay-pan` is non-exportable, auto-rotates every 90 days, and
  `rails qasidpay:cards:rewrap` re-wraps data keys after a rotation. The app policy can create/unwrap
  data keys but cannot export or even read the key (`W1-vault.txt` shows the denials).
- **Bootstrap:** `bin/gen-secrets` (first run, writes `.env`) → `bin/dlock bin/vault-init` →
  `docker compose up -d`. `vault-init` is idempotent: init (first time), engines, policies, keys,
  import of `.env` secrets, DB roles, AppRoles, then **scrubs `.env`** (only `RAILS_ENV` remains).
  It never stores a root token: each run mints one from the recovery key through a listener bound to
  127.0.0.1 *inside* the vault container (OpenBao ≥ 2.5.3 disables unauthenticated generate-root on
  network listeners) and revokes it on exit. Secrets travel on stdin, never in argv.
- **Dev unseal trade-off:** `seal "static"` auto-unseals from `.vault/unseal.key` (mode 600, git- and
  docker-ignored). That only protects a stolen data volume, because the key sits on the same host.
  Production uses a KMS/HSM seal (`awskms`, `gcpckms`, `azurekeyvault`, `pkcs11`, or a separate
  transit cluster), 3-of-5 recovery shares held by different people, and TLS/mTLS on the listener.

## 2. Least-privilege database roles

`deploy/postgres/roles.sql` + `grants.sql` (run by `vault-init`), plus migration `HardenRuntimeRole`.

| role | used by | rights |
|---|---|---|
| `qasidpay_migrator` | one-off `migrate` service only | owns all 4 production DBs and every object |
| `qasidpay_app` | web, jobs, runners | CONNECT + SELECT/INSERT/UPDATE/DELETE; **no** UPDATE/DELETE/TRUNCATE on `postings`, `journal_entries` (except the `ledger_block_id` column for sealing), `ledger_blocks`, `audit_logs`; read-only `schema_migrations`; cannot CREATE, ALTER, DROP, DISABLE TRIGGER, SET ROLE, `session_replication_role` |
| `qasidpay_ci` | test runner | owns `qasidpay_test` only |
| `qasidpay` | nobody (break-glass) | superuser; random password in `secret/qasidpay/db-admin` |

New tables get DML grants automatically (`ALTER DEFAULT PRIVILEGES`). **Migrations:**
`bin/dlock docker compose run --rm migrate`. Evidence: `W1-db-roles.txt`. 14 of 14 dangerous
statements are refused, and `script/tamper_test.rb` now stops at `ALTER TABLE … DISABLE TRIGGER`
with "must be owner of table postings".

## 3. Passkeys (WebAuthn L3) + step-up

- `webauthn` gem 3.5; Stimulus `webauthn_controller.js` (strict CSP, no inline JS); uses
  `parse*OptionsFromJSON` / `toJSON()` when the browser has them (L3) and a manual fallback otherwise.
- Register on the Security page. This needs a session that passed 2FA or is less than 10 minutes old,
  so a stolen old session cannot add its own passkey. Passkeys are discoverable, `userVerification:
  required`, attestation `none` (the usual consumer choice), and ES256/EdDSA/RS256 are accepted.
- **Sign in with a passkey** (discoverable, `autocomplete="username webauthn"`). It counts as MFA
  (`second_factor_passed`, `auth_method: passkey`). The sign count is checked, a suspected clone is
  audited, and the user handle must match.
- **Step-up** for transfers above Rs 10,000 and for every withdrawal: a passkey assertion produces a
  one-time, 2-minute grant bound to `sha256(purpose | amount | payee)` and stored on the session row.
  It is consumed atomically (`UPDATE … WHERE digest = … AND not expired`), and a different amount or
  payee voids it. This is "dynamic linking" in the PSD2 RTS art. 5 sense. TOTP still works as a fallback.
- The step-up challenge is stored server-side on the session row and is single-use. Login and
  registration challenges sit in the encrypted cookie session and expire after 2 minutes.

## 4. Webhook SSRF guard (`app/services/safe_http.rb`)

Live endpoints must use https on port 443 or 8443. URLs with userinfo are refused. DNS is resolved by
us, and the URL is refused if **any** answer falls in a private, loopback, link-local, CGNAT, multicast
or reserved range, including 169.254.169.254, `fd00:ec2::254`, IPv4-mapped, NAT64, 6to4 and Teredo
addresses. The connection is **pinned** to the vetted IP (`Net::HTTP#ipaddr`, TLS still verifies the
hostname), so DNS rebinding is useless. Redirects are not followed, timeouts are short and the response
body is capped. Checks run at endpoint creation and again on every delivery; a refusal disables the
endpoint and records the reason. The sandbox bank (`banksim:4000`) is allowed **only for test-mode
endpoints**, by exact host:port (`WEBHOOK_TEST_ALLOWLIST`). The old live endpoint that pointed at
banksim was disabled with reason "ssrf_guard: live endpoints must use https".

## 5. Operational weak spots

- **Bank inbox** (`InboundWebhookProcessor`): the row is committed first. Apply and mark-processed then
  happen in one transaction (`FOR UPDATE SKIP LOCKED`). Failures and callbacks that arrive before our
  own `external_ref` stay unprocessed, and `InboundWebhookRetryJob` (every 30 s) re-applies them. After
  20 failed attempts there is one ops alert per row.
- **Settlement:** batch row + ledger reservation + bank transfer row in **one** `transaction(requires_new:)`.
  `BankPayoutJob` uses `enqueue_after_transaction_commit`, so it waits for the commit. If a payout
  cannot start, nothing is left behind, an ops alert is raised and the other merchants still settle.
  `SettlementWatchdogJob` (every 5 min) heals batches whose payout already finished and alerts on
  batches stuck in `paying` for more than 30 minutes. New LedgerVerifier check: `settlement_batches_linked`.

## 6. Key rotation

- **AR Encryption:** `bin/vault-init rotate-ar-key` → restart → `bin/rails qasidpay:encryption:reencrypt`
  → `bin/vault-init retire-ar-keys`. The previous keys stay in the vault for decryption only.
  Deterministic encryption (CNIC lookups) keeps a single key, because Rails does not support rotating
  deterministic keys. That key is in the vault and its rotation is a re-key migration.
- **Merchant webhook secret:** "Rotate secret" with an overlap of 0/1/24/72 h. During the overlap every
  delivery carries `v1=<new>,v1=<old>`, which is the Stripe scheme.
- **Bank callback secret:** `bin/vault-init rotate-bank-secret`. The previous secret is still accepted
  until `retire-bank-secret`.
- **API keys:** "Roll" issues a new key, and the old one expires after 0/1/24/72/168 h (`expires_at`,
  `rolled_to`).
- **PAN KEK:** `bin/vault-init rotate-transit` + `qasidpay:cards:rewrap`. **AppRole:** `rotate-approle <role>`.

## 7. Sessions & devices

A device is recognised by a long-lived random httponly cookie; only its SHA-256 is stored. A sign-in
from an unknown browser is audited as `security.new_device_login`, triggers a notice and a banner on the
Security page, and marks the session `new_device`. The Security page lists every live session (browser
and API token) with the device, IP, sign-in method and last activity, and offers **Revoke** for one
session or **Sign out all other devices**. Timeouts are unchanged: 15 min idle and 12 h absolute, which
is stricter than NIST SP 800-63B-4 for AAL2.

## 8. Maker-checker (four eyes)

`OpsApproval` + `MakerChecker` + `/ops/approvals` cover three actions: ledger reversal (a NEW entry with
the lines flipped, reference `reversal:<id>`, so an entry can be reversed only once), settlement run or
re-run of a failed batch, and KYC tier change (with a stale-state check). The requester cannot approve,
and a DB CHECK enforces the same rule. Requests expire after 24 h. Both sides need a session that
passed a second factor. Each request records requested, denied, executed, failed or rejected in the
hash-chained audit log. The ops console's "Run settlement" now goes through approval. A second ops user
was added: `ops2@qasidpay.test`.

## 9. Edge & headers (Caddy 2.11)

TLS 1.3 only, with the X25519MLKEM768 hybrid post-quantum group offered first, then X25519 and P-256.
HTTP/1.1, HTTP/2 and **HTTP/3** are served on 8443 (TCP and UDP), and Alt-Svc advertises the right port.
`HSTS max-age=63072000; includeSubDomains; preload`. Other headers: COOP and CORP `same-origin`,
nosniff, `X-Frame-Options: DENY`, Permissions-Policy (camera self, passkeys self, everything else
off), and RFC 9116 `/.well-known/security.txt`. **CSP reporting:** `report-uri` + `report-to csp` +
`Reporting-Endpoints`. `/csp-reports` accepts both report formats, stores reports with query strings
stripped, is capped at 16 KB (edge + app), is throttled to 30/min/IP, allows at most 300 stored per
minute overall, and keeps reports for 30 days. Real browser reports were captured during the browser
run. They found Turbo's progress-bar `<style>`, which now gets the page nonce (`style-src` nonce,
still no `unsafe-inline`).

## 10. Supply chain

`bin/security-scan` runs `bundler-audit --update` and Trivy 0.77 (image vulnerabilities HIGH/CRITICAL
with a fix available, plus a secret scan of the image) and `trivy config` (Dockerfile/compose). The
Trivy cache volume is deleted afterwards (around 1 GB). Report: `W1-security-scan.txt`. `bin/ci-docker`
now **fails** on any Brakeman warning.

First scan found 11 HIGH OS CVEs (glibc, openssl, zstd, shadow; Debian had fixes) and a CRITICAL "Stripe-style
secret" in `bench/fixtures.json` (real sandbox API keys/tokens baked into the image). Fixed with
`apt-get upgrade` in the Dockerfile base stage and `.dockerignore` for `bench/fixtures.json` + `bench/results/`
(k6 mounts `bench/` from the host). Re-scan: bundler-audit clean, 0 HIGH/CRITICAL, 0 secrets, 0 misconfigs.

## 11. fintech-security-review pass (STRIDE + OWASP) over the W1 changes

| finding | sev | file | fix |
|---|---|---|---|
| Bench fixtures (API keys, session tokens) inside the image | high | `.dockerignore` | excluded |
| OS packages with fixed HIGH CVEs | high | `Dockerfile` | `apt-get upgrade` |
| A stale password-only session could remove the owner's passkeys | medium | `passkeys_controller.rb` | fresh/2FA session required for destroy too (+ test) |
| `pan` and WebAuthn `credential` blobs not in the log filter | low | `filter_parameter_logging.rb` | added `pan credential signature attestation` |
| Turbo progress-bar `<style>` blocked by CSP (found by our own CSP reports) | low | `content_security_policy.rb` | style-src nonce |

Checked and fine: every user query is scoped (`current_user.webauthn_credentials/sessions`), every new endpoint is
rate-limited, every sensitive action writes an audit entry, no string SQL, no custom crypto (AES-GCM from
OpenSSL with vault data keys), and webhooks are HMAC-signed with a timestamp.

## Industry references

OWASP ASVS 5.0 (V1.3 SSRF, V6 authentication, V7 sessions, V11 cryptography, V13 configuration);
PCI DSS v4.0.1 (3.5–3.7 key management, 4.2.1 strong TLS, 7.2 least privilege, 8.4 MFA, 10 audit
logs, 6.3.2 component inventory, 6.5.4 separation of duties); NIST SP 800-63B-4 (phishing-resistant
authenticators, reauthentication); W3C WebAuthn Level 3; RFC 9116; hstspreload.org criteria;
Mozilla "modern" TLS profile. Stripe also uses multiple `v1` signatures during webhook rotation and
rolled API keys with an expiry.

## Verify

```
bin/dlock docker compose --profile tools run --rm ci         # 96 tests, Brakeman 0 warnings
bin/dlock bin/vault-init status
bin/dlock bin/security-scan
bash script/edge_evidence.sh
docker compose exec -T web sh -c 'cat > /tmp/p.rb && bin/rails runner /tmp/p.rb' < script/db_privilege_check.rb
```
