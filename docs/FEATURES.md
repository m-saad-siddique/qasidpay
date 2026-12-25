# QasidPay feature tour

A screenshot tour of every part of QasidPay a person can see. The screenshots come from the automated
UI runs in [`docs/evidence/`](evidence/) (`W5-final/`, `W6-e2e/`, `W12-screens/`). All people, shops and
amounts are sandbox seed data: Ayesha and Bilal are demo customers, Hamza runs the demo shop "Chai Corner",
and Sara and Omar are the two demo ops users.

Desktop shots are 1440 px wide. Phone shots are 390 px wide. The app has light and dark themes that follow
the system setting.

**Contents:** [Customer web](#customer-web) · [Merchant console](#merchant-console-biz) ·
[Checkout and public pages](#checkout-and-public-pages) · [Ops console](#ops-console) ·
[QasidChain explorer](#qasidchain-explorer) · [Mobile app](#mobile-app) · [Design system](#design-system)

---

## Customer web

### Landing and sign-up

The public landing page and the sign-up form. Sign-in is passkey first, with password plus TOTP as the fallback.

<p>
  <img src="screenshots/public-home-1440.png" alt="Landing page, desktop" width="70%">
  <img src="screenshots/public-home-390.png" alt="Landing page, phone" width="22%">
</p>

<img src="screenshots/web-register-1440.png" alt="Open your wallet form" width="70%">

### Home

Balance from the ledger, quick actions, money requests waiting for you, spending by category, limits and
recent activity. Phones get a bottom tab bar instead of the sidebar.

<p>
  <img src="screenshots/web-wallet-1440.png" alt="Wallet home, desktop" width="70%">
  <img src="screenshots/web-wallet-390.png" alt="Wallet home, phone" width="22%">
</p>

The same page in dark mode:

<img src="screenshots/web-wallet-1440-dark.png" alt="Wallet home, dark mode" width="70%">

### Send money

Pick a person by @handle, email or mobile, type the amount on a keypad and send. The side panel explains
what happens behind the button: one-time key, row locks, rules under the lock, one balanced entry, sealed
within about 5 seconds.

<p>
  <img src="screenshots/web-send-1440.png" alt="Send money, desktop" width="70%">
  <img src="screenshots/web-send-390-dark.png" alt="Send money keypad, phone, dark mode" width="22%">
</p>

Large payments need a hold-to-confirm sheet, and above Rs 10,000 a passkey or 2FA code.

<img src="screenshots/web-hold-to-confirm-1440.png" alt="Confirm this payment: Send Rs 12,500?" width="70%">

### Command palette

Press ⌘K to jump anywhere or type an intent such as "send 500 to @bilal3". It opens the form filled in;
you still confirm.

<img src="screenshots/web-command-palette-1440.png" alt="Command palette with a send intent" width="70%">

### Receipt with ledger proof

Every receipt shows the entry hash, the block it was sealed in and its anchor on QasidChain.

<img src="screenshots/web-receipt-1440.png" alt="Transfer receipt with proof on the ledger" width="70%">

### Pay hub, receive and request

All ways to move money in one place: scan, send, receive, request, bank transfer, bills, scheduled
payments, split a bill, add money, withdraw, convert and pots.

<img src="screenshots/web-pay-hub-1440.png" alt="Pay hub" width="70%">

Receive with a personal QR code. A dynamic QR with an amount is HMAC-signed into the link so nobody can edit it.

<img src="screenshots/web-receive-1440.png" alt="Receive money QR" width="70%">

Payment requests have their own link and QR.

<img src="screenshots/web-request-1440.png" alt="Payment request with QR" width="70%">

### Split a bill

Split a total between friends and track who has paid.

<img src="screenshots/web-split-bill-1440.png" alt="Split bill: Dinner at Monal" width="70%">

### Activity and notifications

Every movement of the wallet, straight from the immutable ledger, with CSV export. Notifications arrive
live over WebSockets.

<img src="screenshots/web-activity-1440.png" alt="Activity list" width="70%">

<img src="screenshots/web-live-toast-1440.png" alt="A live notification toast: Bilal sent you Rs 250" width="70%">

<img src="screenshots/web-notifications-1440.png" alt="Notifications page" width="70%">

### Insights

Spending by category, a six-month chart and budgets that warn at 80 % and 100 %. Charts have a data table
for screen readers. Shown in dark mode:

<img src="screenshots/web-insights-1440-dark.png" alt="Insights in dark mode" width="70%">

### Virtual card

A virtual debit card with freeze, online-payment switch, per-payment limit and card activity (held,
captured, declined). Showing the full card details is audit-logged.

<img src="screenshots/web-card-1440.png" alt="Cards page" width="70%">

### Add money and withdraw

Top-ups are pull requests to the bank, credited exactly once when the signed bank callback arrives.
Withdrawals reserve the money first, then pay; a bank rejection returns it with a reversal entry.

<p>
  <img src="screenshots/web-add-money-1440.png" alt="Add money from the bank" width="46%">
  <img src="screenshots/web-withdraw-1440.png" alt="Withdraw to bank" width="46%">
</p>

### Bank transfers (Raast) and scheduled payments

Save a payee by IBAN or Raast ID; the account title is fetched from the bank before money moves. IBANs are
checked with ISO 13616 MOD-97. Standing orders run once per date, exactly once, even if the job runs twice.

<p>
  <img src="screenshots/web-raast-1440.png" alt="Bank transfers (Raast)" width="46%">
  <img src="screenshots/web-scheduled-1440.png" alt="Scheduled payments" width="46%">
</p>

### Bills and currencies

Look up a bill by consumer number, then pay it. Hold USD, AED, GBP, EUR and SAR next to rupees, with firm
60-second quotes.

<p>
  <img src="screenshots/web-bills-1440.png" alt="Bills and top-ups" width="46%">
  <img src="screenshots/web-currencies-1440.png" alt="Currencies" width="46%">
</p>

### Pots and pay later

Savings pots with goals, optional lock dates and round-ups. A small credit line, booked against the
company's own capital so customer funds stay safeguarded.

<p>
  <img src="screenshots/web-pots.png" alt="Savings pot with deposit and take-out" width="46%">
  <img src="screenshots/web-pay-later-1440.png" alt="Pay later credit line" width="46%">
</p>

### Identity and security

KYC upgrade through a simulated NADRA check and an officer's approval. The security page lists passkeys,
two-factor codes and every signed-in device; each one can be signed out.

<p>
  <img src="screenshots/web-kyc-1440.png" alt="Verify your identity" width="46%">
  <img src="screenshots/web-security-1440.png" alt="Security: passkeys, 2FA, devices" width="46%">
</p>

---

## Merchant console (`/biz`)

### Overview

Gross today, success rate, settled balance (instant settlement with receipts on QasidChain), 14-day
volume, revenue chart, quick charge and recent payments with refund, capture or void in place.

<p>
  <img src="screenshots/biz-dashboard-1440.png" alt="Merchant overview" width="70%">
  <img src="screenshots/biz-dashboard-390.png" alt="Merchant overview, phone" width="22%">
</p>

Dark mode:

<img src="screenshots/biz-dashboard-1440-dark.png" alt="Merchant overview, dark mode" width="70%">

### Counter

Type the bill, the customer scans, the screen turns green when the ledger confirms. No card machine.

<img src="screenshots/biz-counter-qr-1440.png" alt="Counter QR waiting for the customer" width="70%">

### Get paid: links, invoices, plans

Payment links (fixed or open amount, single or multi-use, authorise-only), invoices with a hosted pay page
and reminders, and subscription plans with wallet mandates and dunning.

<img src="screenshots/biz-payment-links-1440.png" alt="Payment links" width="70%">

<p>
  <img src="screenshots/biz-invoices-1440.png" alt="Invoices" width="46%">
  <img src="screenshots/biz-plans-1440.png" alt="Plans" width="46%">
</p>

### Disputes

A disputed amount is held from the balance. The merchant answers with evidence before the due date, or accepts.

<img src="screenshots/biz-dispute-1440.png" alt="Dispute evidence form" width="70%">

### Balance and payouts

Available balance, rolling reserve, payout schedule, and standard (free) or instant (1 %) payouts.

<img src="screenshots/biz-payouts-1440.png" alt="Balance and payouts" width="70%">

### Marketplace

Onboard sellers as connected accounts, route a charge to a seller with an application fee, or transfer
from the balance.

<img src="screenshots/biz-marketplace-1440.png" alt="Marketplace" width="70%">

### Developers: webhooks and API docs

Webhook deliveries are signed with HMAC-SHA256, retried with exponential back-off and delivered at least
once. Endpoints are per mode; live endpoints must be public HTTPS URLs. The docs page shows the three-call
integration, sandbox magic values and every endpoint, with an OpenAPI 3.1 spec.

<img src="screenshots/biz-webhooks-1440.png" alt="Webhook deliveries and endpoints" width="70%">

<img src="screenshots/biz-api-docs-1440.png" alt="Developer docs" width="70%">

---

## Checkout and public pages

### Hosted checkout

The amount and merchant are locked on the server. The customer signs in with a passkey or password and
comes straight back.

<p>
  <img src="screenshots/checkout-1440.png" alt="Hosted checkout" width="70%">
  <img src="screenshots/checkout-390.png" alt="Hosted checkout, phone" width="22%">
</p>

<img src="screenshots/checkout-1440-dark.png" alt="Hosted checkout, dark mode" width="70%">

A card payment that triggered 3-D Secure, approved and paid:

<img src="screenshots/checkout-paid-3ds.png" alt="Paid after 3-D Secure" width="70%">

### Payment link, invoice and subscribe pages

<p>
  <img src="screenshots/checkout-payment-link-1440.png" alt="Payment link page" width="31%">
  <img src="screenshots/checkout-invoice-1440.png" alt="Invoice pay page" width="31%">
  <img src="screenshots/checkout-subscribe-1440.png" alt="Subscribe page" width="31%">
</p>

---

## Ops console

### Overview

Safeguarding ratio (money at the bank against money owed), journal entries, ledger chain health block by
block, reconciliation with the bank, latest risk alerts and a risk heat-map. "Verify entire ledger" runs
the 17-check `LedgerVerifier`.

<img src="screenshots/ops-console-1440.png" alt="Ops overview" width="70%">

Dark mode:

<img src="screenshots/ops-console-1440-dark.png" alt="Ops overview, dark mode" width="70%">

### Ledger

Append-only journal entries with their debit and credit lines and block number, system accounts, and
"Request a reversal": a reversal is a new entry with every line flipped, and another ops user must approve it.

<img src="screenshots/ops-ledger-1440.png" alt="Ledger and system accounts" width="70%">

### Approvals (four eyes)

Dangerous actions need two different ops people: one requests, another approves. The requester's own
approval is refused.

<img src="screenshots/ops-approvals.png" alt="Approvals queue with a pending KYC tier change" width="70%">

### Risk and KYC

A risk case with its alerts and recent transfers; ops can add notes, freeze money-out, file an STR or close
it. KYC review shows the applicant (every view is audit-logged) and the NADRA verdict.

<img src="screenshots/ops-risk-case-1440.png" alt="Risk case: account takeover" width="70%">

<img src="screenshots/ops-kyc-review-1440.png" alt="KYC review for a demo applicant" width="70%">

### Audit log

Append-only and hash-chained: each row commits to the previous one.

<img src="screenshots/ops-audit-1440.png" alt="Audit log" width="70%">

---

## QasidChain explorer

The public, read-only explorer at `/chain`: finalized block, validators, anchoring lag, latest blocks,
transactions and the finality of the last 60 payments. Amounts are hidden from the public.

<img src="screenshots/chain-explorer-1440.png" alt="Public QasidChain explorer" width="70%">

A block page with QBFT finality and its settlement legs:

<img src="screenshots/chain-block-1440.png" alt="Block detail" width="70%">

The ops version adds amounts, contract addresses and an anchor audit button that compares every sealed
block with the contract state:

<img src="screenshots/ops-chain-1440.png" alt="Ops chain view" width="70%">

---

## Mobile app

A React Native 0.86 app. The Android build is done; the iOS project exists but has not been built yet. Every API call is signed by a hardware-backed key, and money-out
above Rs 10,000 needs a fingerprint or face signature over the exact amount and payee (see
[ARCHITECTURE.md §10](ARCHITECTURE.md#10-mobile-app-security-protocol)).

These images are the **RN-web preview**: the app's own React components rendered by react-native-web,
with the native security module mocked and the data recorded from the live API. Each image carries a
label saying so (`docs/upgrade/W12-mobile.md`).

### Home, light and dark

<p>
  <img src="screenshots/mobile-home.png" alt="Mobile home, light" width="30%">
  <img src="screenshots/mobile-home-dark.png" alt="Mobile home, dark" width="30%">
</p>

### Send flow

Pick a person, enter the amount, check and pay. The confirm screen states that a fingerprint or face
signs exactly this amount and payee inside the phone's secure hardware.

<p>
  <img src="screenshots/mobile-send.png" alt="Send money" width="30%">
  <img src="screenshots/mobile-amount.png" alt="Amount keypad" width="30%">
  <img src="screenshots/mobile-confirm.png" alt="Check and pay" width="30%">
</p>

### Scan, receive and requests

<p>
  <img src="screenshots/mobile-scan.png" alt="Scan and pay" width="30%">
  <img src="screenshots/mobile-receive.png" alt="Receive QR" width="30%">
  <img src="screenshots/mobile-requests.png" alt="Requests" width="30%">
</p>

### Card, activity and statements

Card details are hidden by default; showing them needs presence and they hide again after 30 seconds.

<p>
  <img src="screenshots/mobile-card.png" alt="Card with controls" width="30%">
  <img src="screenshots/mobile-activity.png" alt="Activity" width="30%">
  <img src="screenshots/mobile-statements.png" alt="Statements" width="30%">
</p>

### Devices and identity

Each phone has its own hardware key; revoking a phone kills its keys' access at once. KYC selfies and CNIC
photos go only to the NADRA check; QasidPay keeps the result and a hash, never the images.

<p>
  <img src="screenshots/mobile-devices.png" alt="Security and devices" width="30%">
  <img src="screenshots/mobile-kyc.png" alt="Verify identity" width="30%">
</p>

---

## Design system

The live style guide at `/styleguide`: colour tokens that meet WCAG AA in light and dark, typography with
tabular numerals for money, and one SVG icon sprite.

<img src="screenshots/styleguide-1440.png" alt="Design system page" width="70%">
