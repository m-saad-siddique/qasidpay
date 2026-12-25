# W8 red team - money integrity (area: money)

**Question:** can an attacker with ordinary credentials (a customer token, a signed-in browser,
a merchant `sk_test_` key, captured bank callbacks) create, duplicate or keep money that is not
theirs, when they hit every money endpoint with 200+ parallel requests?

**How we know:** every attack runs from the attacker box (`redteam` service: no secrets, no DB
access); afterwards a ground-truth oracle reads the database inside web and checks each attack's
real effect (counts of transfers/entries/refunds and exact balances against the setup), then the
shared ledger invariants (LedgerVerifier test+live, duplicate references, negative wallets,
unbalanced entries) run.

```sh
bin/redteam money          # setup -> 60 attacks -> oracle -> invariants -> scoreboard
RT_N=400 bin/redteam money # wider races (default 200 parallel requests per attack)
```

| file | role |
|---|---|
| `redteam/checks/money.pre.rb` | setup inside web: FRESH personas/merchants per run (emails carry a run id, so no earlier run's daily totals, velocity window or card spend skews the maths), exact balances via `Ledger.post!`, objects to race (request, split share, pots, card holds, FX quotes, intents + client secrets, a capped payment link, 150 settled-then-cashed-out payments, signed bank callbacks - signatures only, never the secret) |
| `redteam/suites/money.rb` | the attacks (ids `wh` `ds` `id` `am` `rd` `lim` `mr`) |
| `redteam/checks/money.rb` | oracle: per-attack DB truth -> `docs/evidence/W8-redteam-money-oracle.json` |
| `bin/redteam` (small addition) | the oracle file now gets `RT_PRE` (setup JSON) and `RT_SUITE` (attacker's results) prepended, and an oracle `"ok": false` fails the run |

Browser attacks start from an already signed-in session (the pre script mints the signed
`session_id` cookie): sign-in is rate limited per IP (10 / 3 min) and attacked by the appsec/bots
suites; here the target is the money form behind it (CSRF token, form idempotency key, step-up).
Merchant keys and user tokens are issued 5 per persona so Rack::Attack's per-token limits
(50/s, transfers 60/min) do not hide the race: requests really reach the app concurrently.

## What we found (first run, before fixes)

| id | attack | result before | root cause |
|---|---|---|---|
| am-01, am-03 | amounts `0x2710`, `010000`, `0b...`, `0o...`, `10_000`, `" 10000 "`, `"10000\n"`, `+10000` on API transfers / intents / refunds | **FAIL** - accepted. `010000` moved **4,096** paisa (octal), `0x2710` moved 10,000 | `Kernel#Integer(string)` everywhere: it parses Ruby literals, not decimal money |
| am-02 | `amount[]=1`, `amount[x]=1` | **FAIL** - 500 | `Integer(Array)` -> TypeError |
| am-04 | web form `1e3` | **FAIL** - sent Rs 1,000 (`BigDecimal("1e3")`), `1_0` sent Rs 10 | `parse_rupees` used BigDecimal |
| am-05 | `currency=USD` / `XXX` on PKR-only endpoints | **FAIL** - 201, the USD-meant amount moved as PKR | unknown params ignored |
| rd-01 | split Rs 139 into 100 x Rs 1.39 | **FAIL** - fees 300 vs 348 paisa (-14 %) | `Merchant#fee_for` Float round-half-up |
| lim-01 | 200 parallel transfers vs the 10/min velocity rule | **FAIL** - **46** transfers in a minute | `RiskEngine.assess_transfer` counted recent transfers BEFORE the wallet lock (check-then-act) |
| ds-06b | close a pot while 40 deposits hit it (x5) | **FAIL** - Rs 112 stuck in closed pots (oracle) | `PotsService.move!` checked `status == "active"` on a stale row |
| mr-01 | merchant cashes out, then 300 parallel refunds over 150 payments | **FAIL** - 146 refunded, **Rs 14,600 advanced** by us (receivable unbounded) | refund shortfalls were advanced without any cap |
| ds-07b | capture after void of a card hold (web) | 500 on the loser | `CardsService.capture!` raises ArgumentError, controller did not rescue |

Everything else held on the first run: double spend on API transfers, web form, double-click
storms, QR pay, request/split pay, pot withdraw, card auth, FX execute, payouts, payment-intent
confirm (same and different customers), payment-link cap, refund-vs-dispute-vs-settlement,
over-refund, cross-user idempotency keys, bank callback replay/forgery/old timestamp/tamper/
edge, daily/wallet/card/credit limits. The DB guards (unique references, no-overdraft CHECK,
row locks) did their job; the bugs were all in the code that runs BEFORE them.

## Fixes (each with a regression test)

1. **`MinorUnits.parse!`** (`app/services/minor_units.rb`) - the one parser for external amounts:
   Integer, or ASCII digits without sign/space/leading zero, <= 15 digits; else ArgumentError.
   Used by every money service (`TransfersService`, `PaymentsService` create/capture/refund,
   `PayoutsService`, `CardsService`, `PotsService`, `FxService`, `CreditService`, `BankingService`,
   `ConnectService`, `RequestsService`, `SplitBillsService`, `DisputesService`,
   `ScheduledTransfersService`, `BillsService`, `RaastService`).
   API: `Api::V1::BaseController#check_money_params` (before every POST/PATCH) refuses a malformed
   `amount` / `amount_to_capture` / `application_fee_amount` with 400 `parameter_invalid` and any
   `currency` other than PKR with 400 `currency_unsupported` (Stripe also rejects parameters it
   cannot honour rather than guessing). Tests: `test/services/w8/money_amounts_test.rb`,
   `test/integration/w8_money_api_test.rb`.
2. **`parse_rupees`** (ApplicationController): regex `\d{1,12}(\.\d{1,2})?` after removing
   thousands commas, Integer maths, no BigDecimal/exponents/non-ASCII digits. Test: money_amounts.
3. **Fees: integer, rounded up** (`Merchant#fee_for = ceil(amount * bps / 10_000)`): ceiling is
   sub-additive (`fee(a) + fee(b) >= fee(a+b)`), so splitting never pays; the house never
   under-collects by more than 1 paisa per payment. Property test over 500 random splits.
4. **Risk rules under the lock** (`TransfersService.send_money!`): `RiskEngine.assess_transfer`
   now runs after the sender/recipient wallets are locked, in the same savepoint as the limits.
   A block/step-up is RETURNED from the transaction block (not raised) so its RiskAlert/RiskCase
   rows commit, then raised as `Rejected`. Test: `money_races_test` "velocity rule holds" (16
   threads -> exactly 10).
5. **Pots: status under the pot row lock** (`PotsService.move!` and `round_up!` lock the pot,
   same lock `close!` takes). Test: 10 rounds of close vs 7 parallel deposits -> closed pots
   always 0.
6. **Refund advance limit** (`InstantSettlementService::REFUND_ADVANCE_LIMIT_MINOR = Rs 10,000`):
   a refund whose shortfall would take the merchant's receivable above the limit is refused
   (`merchant_balance_insufficient`, 402), checked under the receivable row lock. Industry: Adyen
   refuses refunds beyond the merchant's balance; Stripe allows a bounded negative balance and then
   fails refunds. Chargebacks are not capped (the network imposes them). Test: 15 parallel refunds
   after a full payout -> exactly 10, receivable == limit, verifier green.
7. **Card capture/void loser** -> redirect with the message instead of 500 (`CardsController#settle_auth`).
   Test: parallel capture/void -> exactly one final entry.
8. **Lock timeout = retryable 429, not 500** (`Api::V1::BaseController` `rescue_from
   ActiveRecord::LockWaitTimeout`). Root cause of mr-01's second run (191 x 500 out of 300): every
   refund of ONE merchant queues on that merchant's settled/receivable row locks, and past the DB
   role's `lock_timeout` Postgres cancels the waiter (952 `PG::LockNotAvailable` in the log, no
   deadlocks). Nothing commits (the transaction rolls back and the Idempotency-Key is released),
   so the right answer is Stripe's: `429 lock_timeout` + `Retry-After: 1`, and a retry with the
   same key succeeds. The serialisation itself is correct and stays: the cap check needs the
   receivable lock. Tests: real threads with `lock_timeout = 20ms` (no half refund, verifier
   green, refunds == DB rows) in `money_races_test`; the 429 + same-key retry in `w8_money_api_test`.
   mr-01 now retries 429s with the same key, like a real client.

Bank-callback secret retirement cannot be exercised from the attacker box without rotating the
real vault secret (a W1 runbook step), so it is unit-tested with stubbed secrets
(`test/services/w8/money_webhook_test.rb`: overlap accepts both, after retirement the previous one
is refused; +-300 s tolerance; tamper; header tricks; completed-then-failed is `already_final`).

## Decisions

* **Strict decimal grammar for money** (ISO 20022 / Stripe: amounts are integers in the smallest
  unit, digits only). Lenient parsing is a classic parser-differential bug: the human, the log and
  the ledger must read the same number.
* **Round fees up, per payment** (in the house's favour, documented). The alternative - Stripe's
  "nearest" - needs a minimum fee to stop splitting; the ceiling gets the same property with one rule.
* **Velocity/structuring are money rules**, so they obey CLAUDE.md rule 5 (check after the lock).
  The per-sender serialisation already existed (the wallet row lock); we only moved the check.
* **Bounded refund advances**: we keep advancing small shortfalls (good merchant experience,
  recovered from the next settlement), but our exposure to a merchant that cashed out is capped.

## Scoreboard (final run, 2026-12-21, host load 60 before / 32 after)

**57 PASS, 0 FAIL, 2 SKIP** (rd-05 pot interest and lim-06 budget caps do not exist as blocking
features). Oracle: every per-attack DB check OK. Evidence: `docs/evidence/W8-redteam-money.{json,txt}`,
`-oracle.json`, `-invariants.json`, `-load.json`.

Selected proof from the final run: ds-01 5/200 x 201; ds-09 10/200 payouts; ds-11 33 refunds =
Rs 990; ds-13 3 uses of a max_uses=3 link out of 200 confirms; lim-01 exactly 10 transfers in a
minute (it was 46); lim-02 exactly Rs 50,000/day; mr-01 exactly 100 refunds = Rs 10,000 advance
(it was 146 = Rs 14,600), then 100 x 402 merchant_balance_insufficient and 100 x 409, and no 500;
wh-01 200 replays of one callback -> 1 applied + 199 duplicates; wh-09 100 "completed" + 100
"failed" -> exactly one applied.

**Invariants:** duplicate references 0, negative wallets 0, unbalanced entries 0, live verifier
green. The test-book verifier showed `no_ghost_records` false: 228 Transfer rows with note
"history" and no journal entry, from senders `rt-bot-benign*@redteam.test`.
`redteam/checks/bots.pre.rb` inserts them (another area). This was reported to the W8 lead and
not touched here.

## How to run the tests

```sh
bin/dlock docker compose --profile tools run --rm -q -v "$PWD:/rails" ci bash -c 'bin/rails db:create db:schema:load >/dev/null 2>&1; bin/rails test test/services/w8/money_amounts_test.rb test/services/w8/money_races_test.rb test/services/w8/money_webhook_test.rb test/integration/w8_money_api_test.rb'
```

## Out of scope / notes

* Pot interest (rd-05) does not exist; budgets (lim-06) only notify - both SKIP with the reason.
* `card_testing` freezing can stop parallel card authorizations before the balance does (ds-07):
  that is a defence, the oracle checks holds + wallet == start.
