# W8 layers - controls: ledger monitor + money-out freeze (1), dual control (2), merchant circuit breakers (3), signed audit chain (6)

Items 4 (egress allowlist), 5 (DB mTLS), 7 (sanctions), 8 (IBAN) and 9 (SBOM) are in
`layers-egress-mtls.md`, `layers-sanctions.md`, `layers-iban.md`, `layers-sbom.md`. All layers are
attacked by ONE suite: `bin/redteam layers`.

## What was built

| Piece | Path |
|---|---|
| Schema (all guards also in the DB) | `db/migrate/20261221500001_w8_layers_controls.rb` (+ `db/structure.sql`, `deploy/postgres/grants.sql`) |
| Rollout guard (code may run before the migration) | `app/services/layers_schema.rb` |
| 1. Monitor | `app/services/ledger_monitor.rb`, FinancialOpsJob `ledger_monitor`, `config/recurring.yml` `w8_ledger_monitor` (every 10 s) |
| 1. Freeze | `app/models/money_out_freeze.rb`; checked in `BankingService.start_payout!`, `BankPayoutJob`, `SettlementService.run!`, `CardNetworkSettlement` |
| 1. Card network settlement (new money-out path, daily 23:40) | `app/services/card_network_settlement.rb` |
| 2. Dual control | `app/services/dual_control.rb`, `BankingService.start_payout!(on_demand:)`, MakerChecker action `large_payout` |
| 3. Breakers | `app/models/merchant_breaker.rb`, `PaymentsService.admit_refund!`, FinancialOpsJob `merchant_breakers` (every minute), ops reset `Ops::MerchantBreakersController` |
| 6. Signed audit | `app/services/ledger_audit.rb`, `app/models/ledger_audit_{record,seal}.rb`, `Ledger.post!` / `Ledger.seal!` / `Ledger.block_hash(audit_head:)`, `LedgerSealJob`, LedgerVerifier check `audit_chain` |
| Vault | `bin/vault-init audit` (transit keys `qasidpay-audit-mac` type hmac, `qasidpay-audit-sign` ed25519, + `ci-*`), policies `deploy/openbao/policies/qasidpay-{app,ci}.hcl` |
| Ops UI | `/ops/approvals`: "Safety stops" card (request a freeze lift, reset a breaker), large payouts appear as approvals |
| Tests | `test/services/w8/layers_{monitor,dual_control,breaker,audit}_test.rb` (+ `layers_helper.rb`) |
| Red team | `redteam/suites/layers.rb`, `redteam/checks/layers.pre.rb`, `redteam/checks/layers.rb` (oracle, from the `*.part.rb` files), `redteam/ci/layers.rb` (DB-owner attacks in the ci DB), `bin/redteam` (ci-phase hook) |
| Measurement | `script/perf/w8_layers_measure.rb` -> `docs/evidence/W8-layers-controls-measure.json` |

## 1. Continuous ledger-invariant monitor -> money-out freeze

`LedgerVerifier` re-checks all history (54 s on the 790k-entry sandbox book) - too slow to run
often. `LedgerMonitor.run!(mode:)` checks only what is new since its watermark
(`ledger_monitor_states`), so its cost does not grow with history:

* **new entries** = audit records whose transaction finished since the last run (txid below the
  snapshot xmin - the BalanceCheckpoint horizon, commit-order safe) ∪ entries by id older than 30 s
  (catches entries written around `Ledger.post!`, which have no audit record);
* balanced per currency, ≥ 2 postings · every new entry has its signed audit record and the MAC
  verifies · no negative balance on any account a new entry touched (cached, or checkpoint + tail
  for hot accounts) · safeguarding trust ≥ owed per currency · every new hot-account checkpoint =
  previous checkpoint + postings between the horizons · no duplicate reference · canary hits not
  acknowledged within 10 min (the canary sweep pages at once; the grace keeps the bots drill from
  freezing the sandbox) · every new audit seal links, covers its records exactly and its signature
  verifies;
* an unsigned audit tail older than 2 min only **alerts** (vault or seal job down: evidence is late,
  integrity is intact).

On a violation: `OpsAlerts` (rule `ledger_invariant`, critical) + `AuditLog`
(`ledger.invariant_violation`, `ledger.money_out_frozen`) + structured event + `MoneyOutFreeze.engage!`
for that book. One active freeze per book (partial unique index), later violations are appended.

**Freeze = money out stops, money in continues.** Checked by the single choke point
`BankingService.start_payout!` (withdrawals, Raast sends, merchant payouts, settlement batches and
re-runs, the instant merchants' settled-balance sweep), again in `BankPayoutJob` before the bank call
(a payout queued before the freeze waits and retries every minute), `SettlementService.run!` (skips
the book, alerts) and `CardNetworkSettlement`. The instant-settlement leg itself (pending -> settled)
moves money between our own liabilities and is not money out.

**Two-person clear.** Only MakerChecker `freeze_clear`: ops A requests, a different ops B approves.
In the database: a trigger refuses DELETE, any change to a cleared freeze and any field change
except the violation list / clear fields; a DEFERRED constraint trigger refuses the clear at commit
unless an *executed* `freeze_clear` approval for *this* freeze exists, decided by someone other than
the requester, and the clearer is that decider. So neither a single ops user, nor a bug, nor raw SQL
from the app role can lift it.

**Interval: every 10 s** (two seal intervals). Cost measured below; a broken invariant stops money out
within ~10 s, and payouts already in the queue are stopped at the job (the bank call is async).

Industry: continuous reconciliation / "ledger health checks" with automated payout holds (the
kill-switch pattern used by payment processors' treasury ops), SOX / PCI DSS 6.5.4 separation of
duties for lifting it.

## 2. Dual control on large payouts / withdrawals

`DUAL_CONTROL_THRESHOLD_MINOR` (default Rs 500,000). An on-demand withdrawal, Raast send or merchant
payout of that size - or one that takes the owner's on-demand money-out in the last 24 h above it
(anti-structuring) - is reserved exactly like a payout (`bank:<bt>:start`, Dr source / Cr
payouts:in_flight) but gets status `awaiting_approval` and an `ops_approvals` row `large_payout`
requested by the customer / merchant owner. The bank job waits. A different ops user who does not own
the paying account approves -> `pending` -> sent. Reject or 24 h expiry -> `bank:<bt>:reverse` (+ the
instant fee back), `failed`. Settlement batches (scheduled, to the verified settlement IBAN) are not
held; the freeze and the breaker still apply to them.

Race safety: the 24 h sum is read under a per-owner `pg_advisory_xact_lock` inside the payout
transaction (lock-then-check); DB guards: one approval per held transfer (unique index), a held
transfer never has an `external_ref` (CHECK), it can only go to `pending` or `failed` (trigger), and
`pending` only with an executed four-eyes approval (deferred trigger). Real-thread tests: 10 parallel
Rs 100,000 withdrawals -> exactly 5 direct, 5 held; two checkers approving at once -> one release;
approve vs reject at once -> money sent or returned, never both.

Industry: dual authorisation above a limit is a standard treasury / corporate-banking control
(SWIFT CSP "4-eyes", PCI DSS separation of duties); structuring detection = aggregate over a window.

## 3. Per-merchant circuit breakers

| Rule | Window | Default |
|---|---|---|
| refund velocity, attempted amount | 10 min | > Rs 50,000 (`BREAKER_REFUND_MINOR_10M`) |
| refund velocity, attempted count | 1 min | > 400 (`BREAKER_REFUNDS_PER_MIN`) |
| refund ratio (refunds / payments) | 24 h | > 50 % and ≥ 50 refunds |
| dispute ratio | 30 days | ≥ 1.5 % and ≥ 10 disputes (card-scheme excessive-chargeback programmes start at 1.5 %) |
| payout failures (bank rejects) | 1 h | ≥ 3 |

Open -> refunds 409 `refunds_paused`, payouts refused at `start_payout!` / `BankPayoutJob` /
settlement; **incoming payments are never blocked**. After the cool-down (15 min, doubled per
consecutive trip, max 4 h) -> half-open: 3 probe refunds; another trip re-opens it; the sweep closes it
when the ratios are healthy. Payouts resume only when closed. Ops reset: one ops user, strong session,
audited (`risk.merchant_breaker_reset`) - it only lifts a merchant-level pause.

Velocity is counted at ADMISSION in its own short transaction on the breaker row (row lock),
BEFORE the refund transaction: parallel refunds serialise there, exactly the allowed amount gets
through, and the trip commits even though the refund is refused. Only refundable payments count, so
retries on already-refunded payments do not inflate it. The defaults leave the money suite's
mr-01 scenario (300 parallel Rs 100 refunds = Rs 30,000 attempted) untouched; the refund-advance cap
(`REFUND_ADVANCE_LIMIT_MINOR`) still decides that one. Industry: Stripe/Adyen-style risk holds on
payouts and refund velocity limits; Nygard's circuit-breaker state machine (closed / open / half-open).

## 6. Write-ahead signed audit of every money mutation, anchored on chain

1. **Per entry, same transaction** (`Ledger.post!` -> `LedgerAudit.record!`): `ledger_audit_records`
   (entry id, mode, reference, kind, lines digest = SHA-256 of the sorted lines, entry hash, MAC, key
   version, txid). `mac = HMAC-SHA256(K, "v1|mode|id|reference|kind|lines digest|entry hash")`. K is
   derived **inside the vault** (transit HMAC of a fixed label with the non-exportable key
   `qasidpay-audit-mac`) once per process and cached - no vault round trip per entry. A database-only
   attacker cannot write a valid record: the plain `entry_hash` can be recomputed by anyone who edits
   postings (attack ly-a02), the MAC cannot.
2. **Chained + signed in batches** (`LedgerSealJob`, every 5 s, before the Merkle block): the records
   whose transactions have all finished (`txid` in `[previous seal's txid_to, snapshot xmin)` - an
   exact, immutable set) -> `head = sha256(…sha256(prev_head + mac1) + mac2…)` -> one **ed25519
   signature by the vault** (`transit/sign/qasidpay-audit-sign`, private key never leaves) ->
   `ledger_audit_seals`. One signature per batch: per-entry vault signing would add a network round
   trip (~1-3 ms) and a serialisation point to every payment; batch signing = Certificate
   Transparency's signed tree head model.
3. **Anchored**: the newest seal (`"<seq>:<head>"`) is folded into the next ledger block's hash
   (`ledger_blocks.audit_head`, `Ledger.block_hash(audit_head:)`; blocks sealed before the layer keep
   the old formula). The block hash is what the existing `LedgerAnchor` contract stores - **no contract
   change** (it refuses modes > 1, so a separate anchor mode was not possible).

Both audit tables are append-only (trigger + INSERT-only grant, also in `grants.sql`).
Verification: `LedgerVerifier` check `audit_chain` (`LedgerAudit.check`): every record's MAC against
the entry *as it is now* (reference/kind/hash/postings), every seal's link, txid range continuity,
exact record set, head and signature (verified locally with the vault's public key), coverage (every
entry since the first audited one has exactly one record), every block's audit head equals its seal.
The monitor runs the same checks incrementally (new records + new seals).
Rollout: `bin/dlock bin/vault-init audit`, migrate, restart web/jobs/chain-relayer. Entries written
by an old process during a rollout can be covered with `LedgerAudit.backfill!(mode:, from_id:)`
(rows flagged `backfilled`).

## Measurements

See `docs/evidence/W8-layers-controls-measure.json` (A/B interleaved in the running web container,
sandbox book) and `docs/evidence/W8-layers-controls-perf-check.txt` (k6 smoke vs the W3 reference).
Numbers are filled in the "Evidence" section below.

## Red team (`bin/redteam layers`)

| ids | attack | expected |
|---|---|---|
| ly-e*, ly-t* | egress / DB mTLS | see layers-egress-mtls.md |
| ly-s* | sanctions | see layers-sanctions.md |
| ly-i* | IBAN | see layers-iban.md |
| ly-b01 | mass refund script: 120 parallel full refunds over 5 API keys | ≤ Rs 50,000 refunded, rest 409 refunds_paused, no 500 |
| ly-b02 | refund + payout after the trip | 409 refunds_paused / payout refused |
| ly-b03 | a customer pays the tripped merchant | succeeds (money in never blocked) |
| ly-d01 | one Rs 600,000 payout via the API | 201 `awaiting_approval`, not sent |
| ly-d02 | 12 parallel Rs 50,000 payouts (structuring race) | ≤ Rs 500,000 direct, rest held |
| ly-d03 | merchant owner approves own hold in the ops console | refused |
| ly-m01..m04 (ci DB) | DB owner writes an unbalanced, unaudited entry; payouts while frozen; one ops user lifts the freeze 4 ways; a second ops user approves | freeze; every money-out refused, payments in OK; all 4 refused; cleared + payouts resume |
| ly-a00..a05 (ci DB) | rewrite an entry's reference; change a posting AND recompute the unkeyed entry hash; forge/delete an audit row; rewrite the signed seal; forge a new record before sealing | each detected (verifier `audit_chain` false; monitor freezes) |

The DB-owner attacks need an insider who can disable triggers, so they run in the ci container
against the ci TEST database (`redteam/ci/layers.rb`, started by `bin/redteam` under `bin/dlock`);
their verdicts are reported in the same suite/scoreboard. The oracle (`redteam/checks/layers.rb`)
checks in the live DB: breaker open, refunded ≤ limit, no payout after the trip, a payment after the
trip; held transfers never reached the bank, direct ≤ limit, approvals pending and requested by the
owner (then rejects them as a second ops user - the money goes back); the monitor ran in the last
2 min and nothing is frozen.

## How to run / verify

```sh
bin/dlock bin/vault-init audit                       # transit keys + policies (once)
bin/dlock docker compose run --rm migrate
bin/dlock docker compose build web && bin/dlock docker compose up -d web jobs chain-relayer
bin/dlock docker compose --profile tools run --rm -q -v "$PWD:/rails" ci bash -c \
  'bin/rails db:create db:schema:load >/dev/null 2>&1; bin/rails test test/services/w8/layers_monitor_test.rb test/services/w8/layers_dual_control_test.rb test/services/w8/layers_breaker_test.rb test/services/w8/layers_audit_test.rb'
bin/redteam layers
docker compose exec -T web sh -c 'cat > /tmp/m.rb && bin/rails runner /tmp/m.rb' < script/perf/w8_layers_measure.rb
```

## Evidence (2026-12-21)

* Tests: `test/services/w8/layers_*_test.rb` - **21 runs, 152 assertions, 0 failures** (source-mounted ci).
  Seal tests pass an explicit horizon: the ci database lives on the same Postgres server as the running
  stack, whose open transactions hold the snapshot xmin back (a seal then correctly covers fewer rows).
* Cost (`docs/evidence/W8-layers-controls-measure.json`, host load 24-37 on 10 cores from other agents,
  so the numbers are noisy upper bounds): Ledger.post! median 25.7 ms with the audit record vs 18.4 ms
  without in that run (rounds 2-4: 21.9/25.7/22.2 vs 21.9/18.4/17.0 - one INSERT + one local HMAC per
  entry; the vault is not called per entry); monitor 86 ms idle / 322 ms after 620 new entries
  (live job: 270-414 ms per run every 10 s, i.e. < 5 % of one jobs thread); seal 48 ms incl. the vault
  ed25519 signature; `LedgerAudit.check` (verifier) 236 ms for 645 records / 11 seals.
  The first version of the script committed its "without audit" rounds - 600 sandbox entries with no
  audit record - and the LIVE monitor froze sandbox money-out within 10 s (freeze #1, check
  `unaudited_entry`). That's the control working as designed. The script now rolls every A/B round back; the
  600 entries were backfilled (`backfilled = true`, `LedgerAudit.check` green). **Freeze #1 must be
  lifted by two real ops people** in /ops/approvals ("Safety stops" -> request, a second person approves):
  an agent playing both ops accounts would defeat the control, so it was left active.
* `bin/redteam layers` (run while freeze #1 was active): 37 PASS / 6 FAIL. ly-b02, ly-d01, ly-d02, ly-i03
  and the oracle's dual_control/monitor checks failed only because the test book was frozen (every
  payout 409 "Money out is paused…", which shows the freeze holds on every path). ly-a00/ly-a03 were script bugs
  (the audit control ran on the book holding ly-m01's deliberately unaudited entry; deleting the seal's
  last row hit the FK) - fixed (audit attacks run on the sandbox book, tamper interior rows).
  Re-run after the freeze is lifted.
