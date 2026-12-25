# W5 — UI/UX redesign

Audit (before): `docs/upgrade/W5-ui-audit.md` (16 defects, 210 page views). Evidence index with
before/after pairs: `docs/evidence/W5-index.md`. Live component guide: **/styleguide** (signed in).

## What changed

- **Three persona shells instead of one 34-link sidebar.** `UiHelper#ui_area` picks the shell from the
  controller namespace: Customer (Home · Pay · Cards · Activity · Insights · More), Merchant (Overview ·
  Counter · Get paid · Balance · Disputes · Marketplace · Developers), Ops (Overview · Risk & KYC ·
  Ledger & Chain · Approvals · Audit log). Max 7 primary items; everything else lives in **hub pages**
  (`/move` = Pay hub, `/more`) and **section tabs** (Get paid → Links/Invoices/Plans/Subscriptions/Test
  clocks; Developers → API keys/Webhooks/Docs; Risk & KYC → Cases/KYC/Disputes; Ledger & Chain →
  Ledger/QasidChain). A segmented **workspace switch** (Personal | Business | Ops) shows only the areas
  the user may open; the **Live/Sandbox** switch is the same segmented control everywhere, green/amber,
  with a striped sandbox bar under the top bar.
- **Phones:** a bottom tab bar (Home · Cards · raised **Pay/Scan** · Activity · More; merchants get
  Counter in the middle, ops get Approve) with safe-area insets, 48 px targets, sticky blurred top bar.
- **Command palette (⌘K / Ctrl K / "/")** — `palette_controller.js`. Fuzzy search over every page the
  user can reach (list built server-side from the same permissions as the nav) plus intents:
  `send 500 to @bilal`, `request 1200 from ayesha`, `charge 350`, `pay link 4500`, `convert 100 usd to
  pkr`, `top up 5000`, `withdraw 2000`, `freeze card`, `dark mode`, `sandbox`, `sign out`. Intents only
  open the right page **pre-filled** — the page's own confirm (and passkey step-up) still decides.
- **Design system** (`app/assets/stylesheets/application.css`): tokens for colour (light + dark in one
  set via `light-dark()`), spacing, radius, elevation, type, motion; persona accent (`--accent`) per shell.
  Geist variable (self-hosted woff2, preloaded, metric-matched Arial fallback → no CLS on swap), tabular
  numerals for every amount. One SVG **icon sprite** (`app/assets/images/icons.svg`, 86 icons drawn for
  this app, `icon(name)` helper) replaces all emoji icons.
- **Theme**: system by default; the toggle (sidebar, account menu, More, palette) cycles system → light
  → dark and stores a cookie, so the server renders `<html data-theme>` and the first paint is right.
- **Fewer taps**: home has 4 one-tap actions + "Pay again" people; one primary button per screen whose
  label names the outcome ("Send Rs 1,000 to Bilal", "Pay out", "Convert Rs 10,000"); smart defaults
  (payout amount = available balance, bill amount from the lookup, IBAN prefilled, palette prefill).
  **Amount entry** (`shared/_amount_field`): big numerals, quick chips, inline validation (format, 2
  decimals, more than the balance), on touch screens a **keypad** (`keypad_controller.js`, sets
  `inputmode=none` so the OS keyboard stays away). **Hold-to-confirm** for payments ≥ Rs 10,000
  (`hold_controller.js`): press and hold ~0.9 s; tapping or keyboard opens a confirm sheet (`<dialog>`)
  — the accessible alternative. Then the existing passkey step-up runs.
- **Delight**: animated check + CSS confetti + `navigator.vibrate` on receipts/checkout/POS (once per
  receipt, never with reduced motion); Turbo **View Transitions** (`<meta name="view-transition">`, the
  sidebar/top bar/tab bar keep their own transition names so only the page cross-fades).
- **Live data, never optimistic money**: `live_controller.js` listens to the existing notification
  Turbo Stream (Solid Cable); a pushed notification becomes a toast + haptic and reloads every
  `<turbo-frame data-live-refresh>` (home balance, home activity, activity list) from the ledger. The
  receipt shows "Sealing…" and re-polls its proof frame until the block exists; POS shows "waiting" and
  turns green only when the server says `paid`. Ops KPIs reload every 15 s (`refresh_controller.js`).
- **Rich visuals** (`chart_controller.js`, no library): area, bar, sparkline, donut, gauge, heat-map;
  drawn from JSON into a fixed-aspect box (no layout shift), hover **and keyboard** tooltips, and a
  visually hidden `<table>` with the same numbers for screen readers. Home: multi-currency balance
  carousel (`carousel_controller.js`; PKR server-rendered, other currencies lazy from
  `/currencies` frame `fx-slides`), spending donut (lazy frame from `/insights`), activity grouped by
  day with initials/merchant logos. Merchant: revenue area chart, success-rate gauge, volume sparkline,
  payouts timeline. Ops: safeguarding gauge, live KPIs, ledger block strip, risk heat-map (lazy frame
  `/ops/risk_heatmap`: one GROUP BY), verify results as chips. QasidChain explorer kept its visuals,
  re-tokenised (dark mode, no hard-coded light colours, emoji → icons).
- **Auth + landing**: passkey is the first, primary button on sign-in ("or use your password" below),
  demo credentials hint; landing page with device mock, persona cards, no emoji.

## Decisions — what top apps do and why we copied it

| Decision | Reference | Why |
|---|---|---|
| ≤ 7 primary destinations, everything else in "More"/hubs | Revolut, Monzo (Home · Payments · Cards · Hub), iOS HIG tab bars (max 5) | recall beats scanning 34 links; the audit's D1/D3 were a symptom of a flat list |
| Bottom tab bar with a raised centre Pay/Scan | Cash App ($ centre key), Revolut, Easypaisa/JazzCash | the most frequent action within thumb reach |
| Command palette with intents | Linear, Stripe Dashboard ⌘K, Raycast | expert speed without more buttons; intents prefill, never execute money |
| Separate merchant/ops consoles + workspace switch | Stripe Dashboard (account switcher, Test mode toggle), Shopify | different jobs, different nav; mode is always visible |
| Live/Test as a coloured segmented toggle + striped banner | Stripe "Test mode" orange bar | impossible to confuse the sandbox book with live |
| Big-numeral amount entry + keypad | Cash App, Venmo, Monzo | the amount is the decision; keypad avoids keyboard jumping |
| Hold-to-confirm for large sends, sheet as alternative | Revolut "slide to pay"/Apple Pay double-click; WCAG 2.5.7 (dragging alternative) | friction proportional to risk, accessible |
| Toasts instead of inline flashes | Linear, Vercel | no layout shift, auto-dismiss, `role=alert` for errors |
| Light + dark via tokens, system default | Linear, Stripe, iOS | one source of truth; cookie avoids the dark-mode flash |
| Tabular numerals for money | Stripe, Wise | columns of amounts line up; no jitter when live values change |
| Charts drawn as SVG with data tables | GOV.UK / Wise accessibility practice | no CDN (CSP), tiny, screen-reader parity |
| Skeletons for lazy frames | Facebook/LinkedIn, Stripe | perceived speed, no CLS (fixed boxes) |

## Component guide (classes)

Shell `shell/side/frame/topbar/page/tabbar` · page header helper `page_header(title, sub, back:) { actions }`
· `btn` (+ `primary` `subtle` `ghost` `danger` `sm` `lg` `xl` `block` `icon`) · inputs (bare elements,
`field`, `stack-form`, `form-grid`, `input-group`, `label.check`, `.switch-input`, `button.switch[aria-pressed]`)
· `seg` (segmented, radio-based `label:has(input:checked)`) · `chip(.on)` · `shared/_amount_field` ·
`card` (`pad-l` `soft` `flush`), `card-head` · `stat` tiles · `table-wrap(.tall)` + `table.rtable` (stacks
on phones) + sticky `thead` · `list > li > li-main/li-end`, `day-label`, `amt.in/out`, `money()` ·
`avatar(name)` (8 deterministic hues, `square:` for merchants), `icon_avatar` · `badge ok/warn/bad/info`,
`status_badge()` · `empty_state(icon, title, text, action:)` · `skel` · toasts (`layouts/_toasts`,
`toasts#show`) · `callout ok/warn/bad/info` · `dialog.sheet` (+ `dialog_controller`), `dialog.palette`
· `tabs > tab.on` (`subnav()` helper) · `steps > li.on/.done` · `timeline > li.ok/warn/bad/info` ·
`chart-box` (+ `wide` `gauge` `square` `spark` `heat`) with `chart_table()` · `success-mark` +
`celebrate` · `balance-card` + `carousel` · `quick > qa`, `tiles > tile`, `people > person`.

Stimulus controllers added: theme, palette, toasts, dismiss, live, chart, carousel, keypad, hold,
celebrate, refresh, dialog, demo-toast (styleguide); upgraded: amount, poll, clipboard.

## Accessibility & quality

- WCAG 2.2 AA: every text pair ≥ 4.5:1 in both themes, computed: muted `--ink-3` 5.3–5.9:1 (light) /
  6.3–7.3:1 (dark); white on `--brand` 6.3:1, dark `--on-brand` on #8f8aff 6.7:1; status badges 4.9–9.4:1;
  persona accents on their soft backgrounds 4.9–10.7:1; visible
  `:focus-visible` ring; skip link; every form field has a label (visible or `sr-only`) — the audit
  found 22 page views with placeholder-only fields; `aria-current` on nav/tabs; `aria-live` on amount
  messages, passkey status, toasts (alerts use `role=alert`), POS status, receipt proof; 44–56 px
  inputs/buttons, ≥ 24 px targets (SC 2.5.8); `prefers-reduced-motion` turns off animation, confetti
  and view transitions; charts keyboard-focusable with tooltips + hidden data tables.
- No horizontal scroll at 390 px (checked on every route), stacked tables on phones.
- Strict CSP unchanged: no inline `<script>`/`style=`; charts/tooltips use SVG attributes and CSSOM;
  the select chevron is a `data:` image (allowed by `img-src data:`).
- Performance: CSS 79 KB uncompressed (18 KB gzip, cached), icon sprite 12 KB, all Stimulus controllers 48 KB, Geist latin 28 KB preloaded with a metric-matched fallback,
  no JS libraries added, lazy frames for secondary data. Warm-cache 2nd load (`docs/evidence/W5-perf.json`,
  measured while the host load average was ~20 from other projects): FCP/LCP 0.2–1.1 s on every valid
  customer/ops/public route at 1440 and 390, **CLS 0.000 on all of them**; TTFB 20–320 ms. (Rows that
  redirected to /session/new are idle-timeout artefacts of the slow run, not page timings.) Per-route
  LCP/CLS from the first (cold) visit are in `W5-final/W5-report.json`: CLS ≤ 0.05 everywhere.
- Results: 210 views (70 routes × 3 widths) after the redesign: 0 sidebar overflow (was 109), 0 horizontal
  scroll (was 8), 0 unlabeled fields (was 36), 0 detached checkboxes (was 15), dark mode 20/20 clean.
  Query budgets unchanged for existing pages (wallet 16/17, merchant 12/15, ops console 15/16); new pages:
  activity 7, pay hub 7, more 4, heat-map 5. `W5-interactions.txt`: palette intent prefill, hold-to-confirm
  sheet, live toast + frame reload, theme cookie, chart keyboard focus, phone keypad — 0 console errors.

## How to run / verify

- Screens: `node w5_shoot.js <outDir> <prefix> 1440,390 [regex] [light|dark]` (`docs/evidence/W5-shoot.js`; needs puppeteer-core
  + Chrome; sample record ids via `W5_IDS=ids.json`).
- Tests: `test/integration/w5_ui_test.rb` (shells, CSP-clean markup, theme cookie, frames, money-form
  contract) and the W5 block in `test/integration/query_budget_test.rb` (activity, hubs, heat-map).
- Hide the styleguide in a non-sandbox deployment: `QASIDPAY_STYLEGUIDE=off`.
