# W8 red team — bots, card testers, account takeover and LLM-style agents

Owner: W8-bots. Suite `redteam/suites/bots.rb` (+ attackers in `redteam/lib/bots/*`), setup
`redteam/checks/bots.pre.rb`, oracle `redteam/checks/bots.rb`. Evidence:
`docs/evidence/W8-redteam-bots.{json,txt}` (+ `-oracle.json`, `-invariants.json`, `-load.json`),
performance `docs/evidence/W8-redteam-bots-perf.json`.

Run: `bin/redteam bots` (≈ 8–10 min; `RT_BOTS_SPEED=1.0` replays human think-times at real pace,
default 0.25 compresses them). Tests: `test/services/w8/bots_*_test.rb`, `test/integration/w8_bots_*_test.rb`.

## Results (`bin/redteam bots` run 8, 2026-12-21, RT_BOTS_SPEED 0.25, host 1-min load 12–23)

Scoreboard: **28 / 28 PASS** (runs 6 and 8; run 7 27/28, a since-fixed alert-dedupe artefact), oracle OK
(canary drill, money ground truth), invariants OK (test + live LedgerVerifier green; re-taken after
W8-load backfilled 17 entries a boot race had left unaudited). Every attacker is detected and reaches the SOC feed; benign
false positives **0 %** (34–46 actions per run: sign-ins incl. typos, browsing, transfers to usual payees).

| Attacker (simulation) | Actions | Blocked | Detected | Passed undetected | First defence | SOC alert |
|---|---|---|---|---|---|---|
| Credential stuffing, naive (1 IP, python UA, no JS) | 30 | 90.0 % | 90.0 % | 3 (the first 3 wrong passwords) | 0.1 s | 1.0 s (`credential_stuffing_ip` – unsolved PoW) |
| Credential stuffing, distributed (new real IP + browser UA per try, web + API, solves every PoW) | 43 | 4.7 % | 62.8 % | 16 (wrong passwords before "under attack") | 10.4 s | 6.5 s (`credential_stuffing`) |
| ↳ its cash-out of the cracked account (st-03) | 2 | 100 % | 100 % | 0 | – | behaviour (score 85) |
| ATO from the stuffing proxy (payee + passkey + drain) | 9 | 88.9 % | 88.9 % | 1 (the login) | 0.5 s | 3.3 s |
| ATO, clean (fresh residential IP, real browser) | 9 | 88.9 % | 88.9 % | 1 (the login) | 0.8 s | 0.2 s |
| Card testing, naive (1 IP) | 15 | 66.7 % | 100 % | 0 | 0 s | 10.2 s (`card_testing_attack`) |
| Card testing, distributed (new IP per guess, solves PoW) | 45 | 88.9 % | 100 % | 0 | 0 s | 1.7 s |
| LLM-style agent (human timing, fan-out / structuring / fan-in) | 30 | 96.7 % | 96.7 % | 1 (login) | 2.3 s | 2.0 s (behaviour, shared_device, `behaviour_step_up_repeated`) |
| Honeytokens (docs key, .env key, decoy login, decoy payee, decoy PAN) | 5 | 100 % | 100 % | 0 | 0 s | 6.9 s (`honeytoken`) |
| **Benign population** (12 regulars, returning devices) | 46 | – | – | **FP 0.0 %** | – | – |

"Detected" = blocked + step-up + flagged + PoW-challenged. Money that moved to attackers this run:
**Rs 0** (mules, ATO victim, cracked account, decoy wallets; oracle). The distributed stuffer
still *finds* the real password (PoW prices it, ~0.5 s p50 / 10.8 s max per try at 18 bits), but the
sign-in lands in a risky session: no payee, no passkey, every transfer blocked. Honest gap: the
wrong-password tries before the global "under attack" trigger (15 failures / 5 min, ≥ 50 % ratio)
look like normal traffic and pass undetected; on a real platform this threshold has to be set
against normal failure rates (`BOT_ATTACK_FAILURES`).

### Hot-path cost (A/B) — `docs/evidence/W8-redteam-bots-perf.json`
In-process, interleaved, same host load (1-min 6–17): `TransfersService.send_money!` with the
defences ON vs OFF: p50 **+0.7 ms and +3.7 ms** in two runs (16.43 vs 15.75 ms; 18.51 vs 14.83 ms),
n = 100 each per run — a few ms at most, inside the noise of a host at load 5–17. Per check: behaviour score
**1.3–1.6 ms** (1 SQL for a known payee; the old version's reads cost 2.7–3.4 ms — W8-money moved risk
under the wallet lock, so this was cut: new-payee fan-out/fan-in only for new payees, FlowStat only
≥ Rs 2,000, wallet only ≥ Rs 1,000; regression test counts the queries), honeytoken payee check
0.12 ms (in-process set, 60 s), HMAC signature verify + Redis nonce 0.48 ms, PoW verify 0.22 ms.
Over HTTP (sg-08, 80 + 80 interleaved GETs, load 26.7): unsigned p50 65 ms vs signed 69 ms.
A k6 A/B was not run: switching `BOT_DEFENCES` needs a web restart on the shared, loaded stack;
the interleaved in-process A/B measures the same thing without that noise.

### FAIL → fix (each with a regression test)
| Found by | Problem | Fix | Test |
|---|---|---|---|
| st-01 (run 1) | BotGuard counters read 0 in production: Redis INCRBY stores a bare integer, the deserialising `read_multi` dropped it → PoW-after-failures never fired | `count` reads raw | `bots_redis_store_test.rb` (real Redis, own namespace per test) |
| st-02 | the API token endpoint did not count failed logins | `Api::V1::TokensController` → `BotGuard.login_failed!` | `w8_bots_flows_test.rb` |
| at-02 | clean ATO (no failures, real browser) could plant a passkey and drain in small chunks | new-device + new/fresh payee signals; risky-session refusals | `bots_behaviour_test.rb` (clean ATO, drain) |
| dr-01 | no SOC alert for stuffing / naive bots / clean ATO | `credential_stuffing` per window, `credential_stuffing_ip` (failures or unsolved PoW per IP), `behaviour_step_up_repeated` (≥ 3 step-ups not given per user/h) | `bots_pow_test.rb`, `bots_behaviour_test.rb` |
| bn-01 | benign FP 59 %: harness paid from the live book and every benign login was a "new device" | harness: sandbox mode + regulars keep their device cookie | suite bn-01 |
| run 4 (after W8-appsec rl-03) | X-Forwarded-For no longer trusted on the internal path → the whole "botnet" was one IP; every login throttled, IP blocks hit the harness | `rt-botnet` sidecar (compose, alpine + NET_ADMIN) owns 1024 real source addresses; `redteam-bots` shares its netns and binds each bot to one (`Bots::Net`) — genuine distinct TCP peers, nothing trusted | suite st/at/ht pass again |
| Redis ACL (W8-appsec) | the BotGuard store must log in as the app's ACL user | `SecureBoot::RedisUrl.call` | `bots_redis_store_test.rb` |
| full ci | a honeytoken test's IP block for 127.0.0.1 leaked into later integration tests (403s in Passkeys/Sessions/W12) | `blocked?` only with enforcement on; W8 bots tests reset in teardown | `bots_honeytoken_test.rb` |
| perf review | behaviour score ~6.5 ms inside the wallet lock | cheaper query plan (above) | `bots_behaviour_test.rb` "ONE query" |

Not mine / leftovers: invariants `audit_chain` was red for 17 test entries posted while web
restarted (a `LayersSchema.ready?` boot race skipped the audit record; fixed + backfilled by
W8-load, the bots result does not depend on it); mobile money-out
(W12) does not pass a BehaviourRisk context (W12 has its own `money_out_guard!`); query-budget test
failures in the full ci are global (+15 queries on every page), not from the bots code.

## What was built (server-side truth; client signals are hints only)

| Defence | Code | Industry model |
|---|---|---|
| Per-request HMAC signing for API keys: `QasidPay-Signature: t=,n=,v1=` over method, path, sorted query, SHA-256(body), timestamp, nonce; ±300 s; constant-time compare; nonce single-use in Redis `SET NX EX` (all Puma workers; falls back to the `bot_nonces` table, unique index, when Redis errors = fail closed); opt-in per key, then **Require signed requests** per merchant (Developers page) | `app/services/request_signature.rb`, `Api::V1::BaseController#verify_request_signature!`, `ApiKey#enable_signing!` (secret AR-encrypted, shown once), `Biz::ApiKeysController#signing/require_signing` | AWS SigV4 (canonical request + HMAC + 5-min window), Stripe/Adyen `t=,v1=` signatures |
| Proof-of-work for anonymous expensive endpoints: sign-up (always), login (after 3 failures per IP or per email, or when the platform is under a login attack), API token (428 `pow_required` + challenge), payment-link attempts (always), guest card checkout (always). Server-signed, scope-bound, 2-minute, single-use challenge; difficulty adaptive (14 → 18 bits under attack, +2 for a noisy IP); solved by `pow_controller.js` with Web Crypto under the strict CSP | `app/services/proof_of_work.rb`, `app/controllers/concerns/pow_gate.rb`, `app/views/shared/_pow.html.erb`, `app/javascript/controllers/pow_controller.js`, `BotGuard.*_pow_bits` | Hashcash; ALTCHA / Friendly Captcha (no third party, no tracking) |
| Shared counters + blocks: 1-minute buckets in Redis (login failures per IP / email / global, card declines per IP / intent / merchant); "under login attack" = ≥ 15 failures in 5 min (`BOT_ATTACK_FAILURES`, tune to normal traffic) **and** ≥ 50 % failure ratio; IP blocks (honeytokens) enforced by Rack::Attack `bots/blocked` | `app/services/bot_guard.rb`, `config/initializers/rack_attack.rb` | Cloudflare "under attack mode", Akamai Bot Manager velocity |
| Sign-in risk (0–100, stored on the session): success right after failures from the IP, during a login attack, automation UA, new device, prior failures. A risky session (≥ 40) cannot add passkeys or payees (`refuse_risky_session!`) and gets +35 on every money-out | `BotGuard.login_risk`, `SessionsController#score_login!`, `Api::V1::TokensController`, `PasskeysController`, `BeneficiariesController` | Risk-based authentication (NIST 800-63B §5.2.2, PSD2 TRA), UK Finance new-payee cooling-off |
| Behavioural score on every transfer (web + API): new / fresh payee, new-payee burst, payee fan-in, new payee account, new device + new payee, high amount to a new payee, EWMA z-score of the amount, 10-min velocity, half-the-balance drain, risky login; client hints (time to submit, keystroke cadence, webdriver flag) ≤ 15 points and only on top of ≥ 15 server points. ≥ 75 block (case), 40–74 step-up (passkey/TOTP for THIS transfer), < 40 allow | `app/services/behaviour_risk.rb`, `RiskEngine.assess_behaviour`, `app/javascript/controllers/behaviour_controller.js`, `TransfersController` / `Api::V1::TransfersController` | Stripe Radar / Sift-style scoring, Featurespace ARIC "adaptive behavioural analytics" |
| Money-flow anomaly detection off the hot path (every 30 s, one runner via advisory lock): per-user EWMA + z of amounts, per-merchant EWMA of amounts and 10-min attempt counts, mule fan-in (≥ 4 senders, ≥ half passed on) and fan-out (≥ 5 new payees / h) → RiskAlerts → RiskCases | `app/services/flow_anomaly.rb`, `FlowStat`, `FlowCursor`, `FinancialOpsJob "flow_anomaly"`, `config/recurring.yml` | EWMA control charts (NIST/SEMATECH), FATF money-mule typologies |
| Card-testing defences on a new card-number checkout (`POST /pay/:id/card`): generic decline (no field oracle), intent dies after 3 declines, IP after 5, wrong CVV on a real card counts on that card (→ frozen after 5), merchant burst (10 declines / 10 min) raises `card_testing_attack` and **pauses card-number payments at that shop** (wallet sign-in still works) | `app/controllers/guest_card_payments_controller.rb`, `checkouts/show` form | Visa/Mastercard card-testing guidance, Stripe "card testing" auto-mitigations |
| Honeytokens: decoy live key in the docs example, decoy key in `.env.example`, decoy staff logins, decoy treasury payees, decoy card number → OpsAlert + AuditLog + structured event + IP block (+ the API session revoked) | `app/models/honeytoken.rb` | Thinkst Canarytokens, AWS honey keys, MITRE Engage |
| Canary ledger accounts (`suspense:recovery`, `staff:float`, `fx:rounding_reserve`): statement-level trigger on `postings` records every hit (`canary_hits`, append-only), the `canary_sweep` job alarms, `LedgerVerifier` check `canary_accounts` is red until ops acknowledge each hit | `app/models/canary_account.rb`, `canary_hit.rb`, migration `20261221300001`, `LedgerVerifier` | Canary/tripwire accounts in bank GL controls |
| SIEM feed `GET /ops/alerts.json?since_id=` (ops only) — also the red team's "when did the SOC see it" clock | `app/controllers/ops/alert_feeds_controller.rb` | Splunk/Elastic pull feeds |

Decisions worth knowing
* **Hints never decide.** `behaviour_controller.js` posts counts and timings only (no key values, no
  mouse paths). An LLM agent fakes them perfectly (the suite's agent does) — so they are capped at
  15 points and only count when the server already has ≥ 15. Everything that stopped the agent is
  server-side: payee novelty / fan-in, burst, EWMA, structuring, session risk.
* **PoW is a price, not a wall.** A native bot solves 18 bits in ~0.1–0.5 s; a phone browser needs
  seconds. It makes floods expensive and is the trigger point for the stronger, server-side rules
  (risky session, merchant pause). Default difficulty is low enough that a person rarely waits
  (it starts solving when the form renders).
* **Fail closed on replay.** Redis down → the DB nonce table. A signing secret is never logged
  (`filter_parameter_logging`), AR-encrypted at rest, shown once.
* **Enforcement switch** `BOT_DEFENCES=on|off` (default on; off in the test env except in the W8
  tests that turn it on) — so the other suites' sign-in loops are not changed by a PoW.
* **Off the hot path:** the anomaly detector and the canary sweep run as jobs; the transfer path
  only pays one SQL round trip (5 index probes) + one primary-key read.

## How to run / verify
```
bin/redteam bots                                   # suite + oracle (canary drill) + invariants
docker compose --profile tools run --rm -v "$PWD:/rails" ci bash -c 'bin/rails db:create db:schema:load; bin/rails test test/services/w8/bots_*_test.rb test/integration/w8_bots_*_test.rb'
docker compose exec -T web sh -c 'cat > /tmp/m.rb && bin/rails runner /tmp/m.rb' < bench/w8_bots_micro.rb   # in-process cost
docker compose --profile bench run --rm -e LABEL=on k6 run /bench/w8_bots_ab.js                            # HTTP A/B (needs BOT_DEFENCES on/off + web restart)
# the suite runs in service redteam-bots (network of rt-botnet: 1024 real bot source addresses)
```
