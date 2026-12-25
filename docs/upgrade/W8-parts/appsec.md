# W8 red team - application security (area: appsec)

Owner: W8-appsec. Three suites, all run from the attacker box (`redteam` service: internal + edge
networks, no secrets, no DB access), each followed by a ground-truth oracle inside web and the shared
ledger invariants:

```sh
bin/redteam authz     # route-table authorization / IDOR sweep + maker-checker (≈ 3 min)
bin/redteam fuzz      # coverage(signature)-guided API fuzzer, 22,000 cases by default (FUZZ_CASES=, FUZZ_SEED=)
bin/redteam appsec    # CSRF, XSS, injection, SSRF, redirects, mass assignment, sessions, step-up,
                      # rate limits, headers, tokens, exports, cache, timing, network position, W12 mobile
```

| file | role |
|---|---|
| `redteam/suites/authz.rb` + `checks/authz.pre.rb` / `checks/authz.rb` | every route of `Rails.application.routes` × every persona that must NOT reach the victim's / other shop's objects (marker strings in each object; fingerprints prove nothing changed) |
| `redteam/suites/fuzz.rb` + `lib/appsec/fuzz_engine.rb` + `checks/fuzz*.rb` | black-box fuzzer over the OpenAPI document (`/api/v1/openapi.json`), corpus kept when a response *signature* is new; oracle: the never-funded fuzz personas' accounts have zero postings |
| `test/integration/w8_appsec_fuzz_test.rb` | the same engine in-process, guided by REAL line coverage (TracePoint on every API controller + the services they call); `FUZZ_RUNS=` |
| `redteam/suites/appsec.rb` + `checks/appsec.pre.rb` / `checks/appsec.rb` | the attack catalogue below; the pre script plants XSS + CSV payloads in every free-text field and mints signed-in cookies + token variants |
| `redteam/lib/appsec/mobile.rb` | a software phone speaking W12's QP-SIG-1 / QP-PRESENCE-1 / QP-ENROLL-1 + sandbox attestation (stdlib OpenSSL) |
| `redteam/report.rb` | scoreboard: a suite is now counted once (latest run wins); `W8-redteam-fuzz-baseline.json` (the before-fixes run) carries `baseline_of: "fuzz"`, not `suite` |

Evidence: `docs/evidence/W8-redteam-{authz,fuzz,appsec}.{json,txt}` (+ `-oracle.json`, `-invariants.json`,
`-load.json`), fuzz corpus `W8-redteam-fuzz-corpus.json`, before-fixes fuzz run `W8-redteam-fuzz-baseline.{json,txt}`.

**Final runs (2026-12-21, after the last web rebuild):** authz 20/20 PASS, fuzz 6/6 PASS (22,000 cases,
2,459 signatures, 0 × 5xx), appsec 50/50 PASS; all three oracles OK. Ledger invariants: the `live` book is OK;
the `test` book's only red check is `audit_chain` - 17 journal entries of the W8-load chaos run
(`w8lchaos*@bench.test`, note `w8L-chaos`, 11:25-11:28Z, while web was being killed/replaced) have no signed
audit record. Not produced by these suites, and left to W8-layers/W8-load. Everything else (hashes, chain, trial
balance, balances, safeguarding, no ghost records) is green.

## Findings and fixes (each fix has a regression test)

| id | attack | before | root cause | fix | test |
|---|---|---|---|---|---|
| az-mc-02 | ops2 approves ops1's ledger reversal that puts money back into **ops2's own wallet** | **FAIL** - executed (reversal posted) | four eyes = two ops *accounts*, not two independent people | `MakerChecker.approve!` refuses a reversal touching an account of the approver (wallet/pots/cards or a merchant they own) | `test/integration/w8_appsec_authz_test.rb` |
| fz-01 | 3,000 mutated API requests | **FAIL** - 107 × HTTP 500 (`Integer(Parameters)`, `can't cast Parameters`, RangeError, `PG::DatetimeFieldOverflow`, `PG::UntranslatableCharacter`, Rack multipart errors, plan CHECKs) | params of the wrong SHAPE reached the code | `ApiParamGuard` (scalars only + documented one-level nesting, base-10 integers, timestamp bounds, NUL refused, RangeError → 400); multipart errors → 400 | `w8_appsec_fuzz_test.rb` (13 regressions + the coverage run) |
| fz-01b | multipart body without a usable boundary on a route parsed inside the stack | 500 ("Error during failsafe response") | ShowExceptions re-parsed the broken body to choose an error format | `W8::RackBadRequestGuard` also inserted right after `ShowExceptions` | `w8_appsec_fuzz_test.rb` "failsafe" test |
| fz-01c | 22,000-case rerun: `PUT /api/v1/subscriptions` (no such route) with a 100 KB `multipart/form-data; boundary=x` body | 2 × plaintext 500 ("Error during failsafe response: multipart boundary not found within limit") | the RoutingError made `ShowExceptions` read the body to pick the error format; nothing had parsed it before | the guard inside `ShowExceptions` now parses form/multipart bodies eagerly (`W8::RackBadRequestGuard, eager: true`; Rack caches the result, no double parse) | `w8_appsec_fuzz_test.rb` "failsafe" test (unrouted PUT case) |
| fz-01d | concurrent `POST /invoices` for one merchant (14 fuzz workers) | 1 × 500 `internal_error` | invoice number = `count + 1`: two requests took the same number; the unique index refused one and the 5× retry ran inside the already-aborted transaction (`PG::InFailedSqlTransaction`); `count + 1` also repeats a number after any gap | `Invoice.next_number` takes `pg_advisory_xact_lock(NUMBER_LOCK, merchant_id)` for the caller's transaction and uses max(number) + 1; `InvoicesService.create!` retries inside a savepoint (also covers the subscription-billing path, which silently skipped a period on that collision) | `w8_appsec_fuzz_test.rb` "invoice-number collision" + "after a gap" |
| fz-02 | response bodies scanned for traces/SQL/class names | **FAIL** - `#<ActionController::Parameters ...>` stored + echoed (23×) | `email[]=` / objects where strings belong | `ApiParamGuard` | idem |
| fz-03 | every 4xx parsed | **FAIL** - 780 bad shapes + 121 non-JSON | errors raised outside the controllers used Rails' `{status,error}` | `W8::ApiErrorsApp` (`config/initializers/w8_api_errors.rb`): one API error shape everywhere under `/api/` | idem |
| sq-02 | sign-in with `email_address[]=<victim>` + the right password, or many wrong ones | **FAIL** - signed in; lockout, per-email throttle, per-email PoW and failed-login counting all skipped (they looked up `'["victim@.."]'`, `authenticate_by` got the raw array → SQL `IN`) = unlimited guesses against one account | non-string credential params | `SessionsController#create` accepts only String credentials and authenticates the SAME normalised email it rate-limits; Rack::Attack keys `email[]=` to the account's counter | `w8_appsec_web_test.rb` sq-02 |
| rl-02 | 26 sign-ins straight to `web:3000` from the internal network, a fresh `X-Forwarded-For` each | **FAIL** - 0 throttled (limit 20/min); also `request.remote_ip` (sessions, audit, BotGuard) spoofable | Rack and Rails trust XFF from every private address - i.e. every container; Rails' RemoteIp even uses XFF from an untrusted peer | `config/initializers/w8_trusted_proxies.rb`: trusted = what `TRUSTED_PROXY_HOSTS` (default `caddy`) resolves to (re-resolved every 30 s) + loopback; `W8::StripUntrustedForwarded` (outermost middleware) deletes X-Forwarded-*/Forwarded/Client-IP/X-Real-IP/True-Client-IP from anyone else | `w8_appsec_web_test.rb` rl-02 |
| np-01 | Redis from the internal network: `PING`, `KEYS rack-attack*`, `DEL` | **FAIL** - open, no auth: an attacker with a foothold could reset login/API throttles, delete BotGuard blocks, pre-claim nonces or block other people's IPs | no `requirepass`/ACL | Redis ACL (`bin/vault-init redis`, additive, W1 pattern like `issue_db_tls`): `default` user OFF, user `app` (secret/qasidpay/app `redis_password`), user `ci` (secret/qasidpay/ci, keys `bots-test:*` only), user `health` (PING only); only SHA-256 hashes in the ACL file (volume `qasidpay_redisacl`); no file = redis does not start; clients via `SecureBoot::RedisUrl` | suite np-01; `test/services/w8/bots_redis_store_test.rb` now runs as ACL user `ci` |
| sf-01 | webhook URLs `http://localhost./`, `https://localtest.me/`, `https://127.0.0.1.nip.io/`, `https://%31%32%37.0.0.1/` | **FAIL** - stored (names the app cannot resolve went to the egress proxy path unchecked) | trailing dot not normalised; no name rules | `SafeHttp.vet!`: strip trailing dots, RFC 1123 host syntax only, refuse single-label / `.localhost .local .internal .home.arpa …`, known loopback wildcard-DNS services (nip.io, sslip.io, localtest.me, lvh.me …) and names embedding a private IPv4; the egress proxy still re-resolves + vets at connect time | `w8_appsec_web_test.rb` sf-01 |
| st-01 | CSV formula behind spaces/quotes / full-width `＝` | hardening (the plain `=...` case was already defused) | `safe()` checked only the first character | `StatementsController::FORMULA` | `w8_appsec_web_test.rb` st-01 |
| (invariants) | every suite after `bots` | `no_ghost_records` red: 228 "completed" transfers without a journal entry | `redteam/checks/bots.pre.rb` created history transfers without ledger entries | history transfers now get their real entries (topup + transfer); the 228 sandbox rows were repaired the same way | invariants files of authz/fuzz/appsec |

## Harness misclassifications (verified, then the expectation fixed)

* **az-attacker `GET /biz/onboarding/new` 200** - by design: any signed-in customer may open the "accept
  payments" form for THEMSELVES (`redirect_to biz_dashboard_path if current_user.merchant`); the body holds
  no foreign marker or private data (sweep: `leaks: []`). Listed in `SELF_ONLY` with this justification.
* **az-api-user-token-on-merchant-routes `POST /payment_intents/:id/confirm` 404** and **shop A key → 401**:
  confirm is the *customer-side* call (user token + the intent's client secret). 404 without the secret
  and 401 for a merchant key are the correct refusals; the oracle shows nothing changed. Confirm is now
  swept in its own persona ("user token without client secret" → 404) and with the merchant key (401/403).
* **az-api-merchant-key-on-user-routes `GET /balance` 200**: `BalancesController#show` branches on the
  token kind - an `sk_` key gets the MERCHANT's own pending balance (by design, documented in the API).
* **az-mc-03 422**: the 422 was the CSRF token of a page that had redirected (password-only session);
  re-run with the 2FA page's token: 302 → `/two_factor/new`, nothing decided (oracle). **az-mc-01**:
  self-approval is refused by `OpsApprovalPolicy` (404) before `MakerChecker` (302 + message); both count.
* **fz-02 rerun (8 × `#<ActionController::Parameters`)**: one connected account (id 13) stored by a run
  BEFORE `ApiParamGuard` and echoed by every `GET /accounts` since; the code path is fixed (regression test).
  `redteam/checks/fuzz.pre.rb` now rewrites such stale rows of the fuzz shop before each run.
* **fz-05 resets**: every `ECONNRESET` was a request line over Puma's limit (query > 10 KB; web log
  `HTTP element QUERY_STRING is longer than the (1024 * 10) allowed length`): Puma's parser closes the
  socket while the client is still writing - the documented Puma-level refusal, not a crash. fz-05 now
  counts those apart, re-sends every other failed request up to 3 × (1 s / 3 s / 6 s) and fails on any
  that stays unanswered or answers 5xx (20 `Net::OpenTimeout`s in one run cleared on retry: Docker DNS /
  host-load stalls, the web container never restarted).
* appsec: JSON/CSV/PDF responses that carry the planted payloads are inert (non-HTML + `nosniff`) and are
  not counted as XSS; the W12 refresh "reuse" inside the 2 s race window answers 409 by design (see below).

## What held (PASS)

CSRF (no/wrong/other-session token, foreign `Origin`, JSON bodies; `session_id` cookie HttpOnly+Secure+SameSite=Lax),
stored XSS on 51 customer/merchant/ops/public pages (strict CSP on every HTML page), reflected XSS on 14
echoing URLs, SQL/NoSQL-style filters/cursors/sort/`pg_sleep`, open redirects, Host/X-Forwarded-Host
poisoning (host authorization + header stripping), CRLF injection, mass assignment (role, kyc_tier,
merchant_id, user_id/sender_id, fee_bps, settlement_speed, status, livemode), session fixation, token
tampering (byte flips, expired, wrong/no purpose, revoked session, a User's signed id, the browser cookie
as a bearer), step-up (no/wrong/array/unicode code, a passkey grant reused for another amount or payee,
TOTP replay web↔API, 12-way race on one code, downgrade via `otp=null/[]`), statement export abuse
(odd months/formats/ids, 16 parallel exports), cache poisoning of `/chain/live` and `/chain` (private,
no shared cache), rate limits via the edge (Caddy overwrites XFF/X-Real-IP/True-Client-IP) and email
case/space variants, timing (API key lookup by digest, `secure_compare` of client-secret digests:
median difference within noise).

Code review for constant-time compares: every secret comparison uses `ActiveSupport::SecurityUtils.secure_compare`
or a digest lookup (`ApiKey.authenticate` by SHA-256, `PaymentIntent#secret_matches?`, `ThreeDsService`,
guest-card dynamic CVV, `RequestSignature`, `BankClient` webhook HMAC, W12 `Mobile::TokenService`,
`Mobile::Attestation`, `Mobile::AppAttest`, `KeyAttestation`); passwords via bcrypt `authenticate_by`
(runs bcrypt for unknown emails); TOTP via ROTP + atomic CAS.

Network position (informational, np-02): from the internal network the attacker box reaches db/pgbouncer
(TLS + per-role passwords), vault (AppRole bound to the network CIDR), web:3000, banksim, the egress proxy
(refuses clients other than jobs/chain-relayer) and **Jaeger (UI 16686 / OTLP 4318) without auth** - traces
are PII-free by design, but a foothold could read timings or inject spans (recommendation: put Jaeger on
its own network with web/jobs, or an OTLP auth extension in production). Web itself is no longer on the edge
network (W8-layers: `dmz`).

## W12 mobile API (attacked, report only - W12 owns these files)

| id | attack | result |
|---|---|---|
| mb-01 | valid `qpat_` token, no signature | 401 - PASS |
| mb-02 / mb-03 | exact replay; same nonce with a new timestamp + signature | 401 `nonce_replayed` - PASS |
| mb-04 | timestamp −120 s / +120 s / 0 / milliseconds | 401 `timestamp_skew` - PASS |
| mb-05 / mb-06 | signature over another body (Rs 1 signed, Rs 9,000 sent), another path, path without the query, another method | 401 `signature_invalid` - PASS |
| mb-07 / mb-08 | device A's token with device B's key/id and vice versa; B's key claiming to be A | 401 - PASS |
| mb-09 | money-out above the threshold without presence; presence over a smaller amount | refused - see evidence |
| mb-10 | refresh-token reuse | immediate reuse (≤ 2 s, same device) → **409 `refresh_conflict`, no revocation** (`Mobile::TokenService::RACE_GRACE`, the OAuth "reuse interval" for a client's own parallel refreshes); after 3 s → 401 `refresh_token_reused` + device revoked - PASS. **Finding for W12 (low):** PROTOCOL.md §3 says any reuse revokes the family; document the 2 s grace (it is only for the same, signature-verified device, so a stolen refresh token alone still cannot be used) |
| mb-11 | device B's refresh token presented by device A | refused - PASS |
| mb-12 | sandbox attestation forged with another key / 2 days old / provider `none` | refused or attestation failed - PASS |
| fz-06 | the fuzzer's mutations on `/api/v1/mobile/*` (~8,400 cases per run) | ****finding for W12 (medium, robustness; seen in 2 of the last 3 runs, the latest run happened not to generate it):**** `POST /api/v1/mobile/auth/passkey` with `credential_json` that is valid JSON but not an object (e.g. `123`, `"x"`, `[]`) → HTTP 500 `NoMethodError: undefined method 'to_h' for an instance of Integer` (`app/controllers/api/v1/mobile/auth_controller.rb:25`, `cred.to_h`). Fix for W12: `return render_error(400, ...) unless cred.is_a?(Hash)` after the parse. The earlier multipart 500s on `/mobile/signals`, `/mobile/auth/passkey/options` and `/mobile/token/refresh` were the shared ShowExceptions re-parse (fz-01c) and are gone. |

## Rollout notes

* Redis ACL: `bin/dlock bin/vault-init redis` (also part of `setup`), then
  `docker compose up -d --force-recreate redis web jobs`. Rotate: `ROTATE_REDIS=1 bin/vault-init redis`.
  Kamal (`config/deploy.yml`) needs the same ACL file on the Redis host.
* `TRUSTED_PROXY_HOSTS` (default `caddy`): if a CDN/WAF sits in front of Caddy, Caddy must be configured
  with `trusted_proxies` for it; the app trusts only Caddy. The bots suite's "botnet via X-Forwarded-For on
  the internal path" simulation no longer works against web:3000 (that was the hole); botnet IPs have to
  come through the edge or from distinct boxes.
