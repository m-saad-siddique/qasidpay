# W4: the advanced financial system

W4 turns QasidPay from "wallet + checkout" into a full payment gateway and a full
consumer wallet. Every feature moves money **only** through `Ledger.post!`, with a fixed
business reference, row locks, and `transaction(requires_new: true)`. Every race that
matters is also guarded **in the database**, not only in Ruby.

* Migration: `db/migrate/20261219300001_create_w4_features.rb`
* Money flows: listed in the header comment of each service in `app/services/`
* Tests: `test/services/w4/*` (gateway, wallet, risk, real-thread races),
  `test/integration/w4_api_test.rb`, `w4_pages_test.rb`, and W4 pages in `query_budget_test.rb`
* Demo data (sandbox book, idempotent): `bin/rails runner db/seeds/w4_demo.rb`

## 1. Gateway (merchants)

| Feature | Where | Ledger entries (reference) |
|---|---|---|
| **Payment links** `/l/<id>`: fixed or open amount, single or multi-use, expiry | `PaymentLink`, `PaymentLinkPagesController` | the normal `payment:<pi>`; a use is counted under the link row lock + `CHECK uses_count <= max_uses` |
| **Auth & capture**: `capture_method=manual`, partial capture, void, auto-void after 7 days | `PaymentsService.capture!/cancel!/expire_uncaptured!` | `auth:<pi>` Dr wallet / Cr `gateway:auth_holds`; `capture:<pi>` Dr holds / Cr merchant (net) + fees + release of the rest; `auth_void:<pi>` |
| **Disputes / chargebacks**: evidence, deadline, won/lost, Rs 500 fee if lost; refunds blocked while open | `DisputesService`, `Biz::DisputesController`, `Ops::DisputesController` (sandbox network) | `dispute:<dp>:hold`, `:close`, `:fee`; one open dispute per payment (partial unique index) |
| **Connect / marketplace**: connected accounts, destination charges with `application_fee_amount`, transfers, pro-rata reversal on refund | `ConnectService` | `connect:<ct>`, `connect_rev:<refund>` |
| **Subscriptions** on a wallet **mandate** (consent text, IP and time stored), trials, cancel or pause, dunning (retries after 1, 3 and 5 days, then unpaid), **test clocks** | `SubscriptionsService`, `/s/<plan>` | normal `payment:<pi>` per invoice; `UNIQUE (subscription_id, period_start)` means a period is billed once |
| **Invoices**: hosted page `/i/<token>` + QR, reminders | `InvoicesService` | normal payment; marked paid inside `PaymentsService.succeed!` |
| **Payouts**: standard (free) or instant (1%, min Rs 10); schedule daily, weekly or manual | `PayoutsService`, `SettlementService.run!` | `BankingService.start_payout!` + `payout_fee:<bt>` |
| **Rolling reserve**: `reserve_bps` of the last `reserve_days` held back | `ReserveService` | `reserve:<m>:<mode>:<n>` (rebalanced under the reserve row lock before every payout) |

## 2. API (Stripe-shaped), `/docs` and `/api/v1/openapi.json`

* `QasidPay-Version: 2026-12-19` (dated versions, echoed back; unknown versions get 400)
* Cursor pagination `limit`, `starting_after`, `ending_before` returns `has_more`; `expand[]=payment_intent`
* New resources: `payment_links`, `refunds`, `disputes`, `accounts`, `connect/transfers`, `plans`,
  `subscriptions`, `test_clocks`, `invoices`, `payouts`, `events` (+ `POST /events/:id/replay`)
* Every money-moving POST needs `Idempotency-Key` (the stored reply is replayed for 24 h)
* OpenAPI 3.1 is generated from one operation table (`ApiSpec::OPS`); a test checks that every documented path is routed

## 3. Wallet (customers)

| Feature | Where | Notes |
|---|---|---|
| **Multi-currency** USD, AED, GBP, EUR, SAR + **FX** (60 s firm quote, 0.5% visible fee, cross-currency P2P) | `FxService`, `CurrenciesController` | one `fx:<quote>` entry **balanced in each currency**; trust account per currency, so safeguarding holds per currency |
| **Raast / bank payees**: IBAN or Raast ID, title fetch before saving | `RaastService`, `BeneficiariesController` | payout via `BankingService`; daily limit checked under the wallet lock |
| **Standing orders**: once, daily, weekly or monthly | `ScheduledTransfersService` | `UNIQUE (scheduled_transfer_id, run_on)`, so one payment per date even if the job runs twice |
| **Bills and mobile top-ups**: biller list, bill lookup, pay | `BillsService` (banksim `/v1/billers`, `/v1/bills/inquiry`) | a payout to the biller; the bank reference is the receipt |
| **Split bill**: equal shares, remainder paisa to the first payer | `SplitBillsService` | each share is a `PaymentRequest` |
| **Savings pots**: goal, lock date, round-ups | `PotsService` | `pot:<id>` is still customer e-money (a liability, safeguarded); form key = reference suffix, so a double submit moves money once |
| **Insights + budgets**: spend by MCC category, 6-month trend, alerts at 80% and 100% | `SpendingAnalytics`, `BudgetService` | the alert level moves forward with a conditional UPDATE: one alert per level per month |
| **Notifications**: live bell | `Notification` (Turbo Stream over Solid Cable) | signed stream name per user |
| **KYC upgrade**: form, simulated NADRA Verisys, ops review, maker-checker | `KycService`, `Ops::KycApplicationsController`, `MakerChecker` (`kyc_application_id`) | CNIC (deterministic) and address are encrypted; viewing is audit-logged |
| **Monthly PDF statement** | `StatementPdf` (no new gem), `statement_path(format: "pdf", month:)` | opening and closing balance, every posting |

## 4. Cards (W4 additions)

* Several cards per user (max 5): standard, **single-use**, **merchant-locked**
* Controls: daily limit, blocked MCC categories, ATM and contactless switches (`CardsService.control_failure`, read under the card row lock)
* **ATM withdrawal** (sandbox): `atm:<auth>` Dr wallet amount+fee / Cr `card:network` / Cr fees
* **3-D Secure** at checkout (`ThreeDsService`): challenge at Rs 2,000 or more, for single-use cards, or for amounts ending in 30 paisa (sandbox).
  The code is HMAC'd, single use, allows 3 attempts and lives 5 minutes. It is enforced inside `PaymentsService.confirm!`, so no caller can skip it.
* Held card authorisations outside the gateway expire after 7 days (`FinancialOpsJob card_hold_expiry`)

## 5. Risk

* Rules in `RiskEngine`: **account takeover** (new device + new payee + Rs 25,000 or more; checked before the review-only rules),
  **card testing** (5 declines on one card in 10 minutes freezes the card; 15 declines at one merchant raises an alert),
  **shared device fingerprint** (one browser behind 3+ accounts), **merchant risk score** (0–100 from dispute, refund and decline rates and account age; 70 or more raises an alert)
* High-severity alerts open a **case** per subject (`RiskCasesService`): freeze, release, file an **STR** (simulated FMU reference, the customer is never notified), close.
  Freezing blocks money out (payments, transfers, cards, bills, FX, payouts); money in still lands. Ops cannot act on a case about themselves.

## 6. Verifier (`LedgerVerifier`) additions

* `trial_balance_per_currency`: debits equal credits in every currency
* `safeguarding_fx`: trust account in X covers the liabilities in X, for every foreign currency
* `auth_holds`: the `gateway:auth_holds` ledger balance equals the sum of open authorisations
* `dispute_holds`: the `disputes:holds` ledger balance equals the sum of open disputes
* `w4_records_linked`: no used FX quote or connect transfer without its journal entry

## 7. Jobs (`FinancialOpsJob`, `config/recurring.yml`)

`capture_expiry` and `card_hold_expiry` every 10 minutes · `subscriptions` every 5 minutes · `invoice_reminders` at 09:00 ·
`standing_orders` at 06:00 · `dispute_deadlines` hourly · `merchant_risk` at 02:30 · `reserve_rebalance` at 23:15.
Each task can safely run twice at the same time (row lock + unique reference per item).

## 8. Sandbox magic

| Input | Result |
|---|---|
| card amount ending 05 / 30 paisa | fraud decline / forces 3-D Secure |
| dispute evidence `winning_evidence` / `losing_evidence` | the network decides won / lost |
| IBAN or Raast ID ending `0000` | account not found |
| consumer number ending `000` | no bill |
| CNIC ending `9999` / a name containing "mismatch" | NADRA not found / low match score (rejected) |

## 9. Security notes (fintech-security-review pass)

* **IDOR**: every lookup goes through the owner's scope (`merchant.disputes`, `current_user.cards`, ...); API cursors are looked up inside the scope
* **Consent**: a mandate is created only by the customer on the subscribe page (consent box), never by a merchant. Test clocks can subscribe only the merchant's own sandbox wallet
* **Step-up**: web money-out (Raast, bills, FX, payouts) above Rs 10,000 needs a passkey or TOTP for that exact amount and payee; every form carries an idempotency key
* **Secrets and PII**: 3-D Secure codes are HMAC'd; CNIC, address and IBAN are encrypted; new parameters added to `filter_parameter_logging.rb`
* **CSP**: no inline script or style; bars use `<progress>` / `<meter>`
* **Tipping-off**: STR filing never notifies the customer
