# W5 UI audit — before the redesign (2026-12-19)

Method: `w5_shoot.js` (puppeteer-core + system Chrome, own profile) signed in as every persona
(public, ayesha@ customer with TOTP, bilal@ tier-1 customer, hamza@ = owner of merchant "Chai Corner"
(verified: `User#merchant.name == "Chai Corner"`), ops@ and ops2@) and loaded **70 routes × 3 widths
(1440 / 1024 / 390) = 210 page views**. Every view was screenshotted full-page and checked in the DOM for:
console + CSP errors, horizontal overflow, sidebar overflow (`scrollHeight > clientHeight`), touch targets
< 24 px at 390 px (WCAG 2.2 SC 2.5.8), form fields with no accessible label, checkbox labels laid out
as a column, emoji used as icons, LCP and CLS (PerformanceObserver).

- Screenshots: `docs/evidence/W5-before/W5-before-<persona>-<route>-<width>.png` (210 files)
- Raw machine report: `docs/evidence/W5-before/W5-before-report.json`
- `/move`, `/more`, `/activity`, `/styleguide` are the new W5 pages; they were 404 before (expected).

## Defects found

| # | Severity | Defect | Where (evidence) |
|---|---|---|---|
| D1 | **critical** | Dark sidebar is `height:100vh` with 30+ items: the background stops at the fold, items below render white-on-white (invisible): "Counter (POS)… Developer docs, Sign out". Overflow measured: customer 162 px, merchant 549 px, ops 501 px. | every signed-in page at 1440/1024, e.g. `W5-before-hamza-biz-dashboard-1440.png`, `W5-before-ayesha-card-1440.png`, `W5-before-ops-ops-console-1440.png` |
| D2 | **critical** | No navigation at all below 900 px: the sidebar is `display:none` and nothing replaces it (no tab bar, no menu). A phone user can only reach pages through in-page links. | all `*-390.png`, e.g. `W5-before-ayesha-wallet-390.png` |
| D3 | high | Information architecture: one flat list of 17 personal + 10 business + 7 ops links, mixed emoji/Unicode icons (💳 ⌗ ↗ 🏦 💡 🐷 ⏳ ✓✓ ⛓ …). No grouping, no hubs, no search. | sidebar on all pages; emoji count per page 15–38 in the report |
| D4 | high | Checkbox labels render as a **column** (`.stack-form label{flex-direction:column}` also hits `label.check`), so the box sits centred and detached from its text. | card controls (10), pots, split, payment links (2), dispute evidence — `W5-before-ayesha-card-*.png`, `W5-before-hamza-biz-links-1440.png` |
| D5 | high | Header user block wraps ("KYC tier 2 · 2FA" breaks over 2–3 lines; name cut at 390 px); page title wraps word-by-word on phones. | `W5-before-ayesha-wallet-390.png`, all 1024 headers |
| D6 | high | Horizontal scroll at 1024 px on wide tables / chain explorer (page width 1056–1432 px). | chain, docs, biz-dashboard, webhooks, test-clocks, ops-console, ops-audit, ops-chain `*-1024.png` |
| D7 | medium | Cards of a row stretch to the tallest neighbour → large empty areas (e.g. "Create a payment link" / "Settlements"; "Card activity" vs settings). | `W5-before-hamza-biz-dashboard-1440.png`, `W5-before-ayesha-card-1440.png` |
| D8 | medium | Unlabeled form fields (placeholder only): amount on quick-pay/receive/request/credit/merchant-QR/POS/connect, note/2FA on send, insights budget form, payout schedule selects, scan code. | `unlabeled` in report (22 page views) |
| D9 | medium | Touch targets < 24 px on phones (inline buttons, block strip, switches). | chain 390 (15), card 390 (13), ops-chain 390 (16) |
| D10 | medium | LCP > 1.5 s on the landing page (4.3 s at 1440), chain tx/block pages and ops approvals (2.3–3 s): render-blocking web font fallback chain + large unoptimised hero. | `lcp` in report |
| D11 | medium | No dark mode, no theme preference; colours are hard-coded hex values outside tokens (chain explorer, banners). | all |
| D12 | medium | Flash messages are static blocks pushed into the page flow (layout shift, never dismissed, not announced as alerts). | after any form post |
| D13 | medium | Charts are static SVG bars without values on hover/focus, no accessible data, no merchant revenue trend, no success-rate visual, no ops KPIs over time. | dashboard, insights, ops console |
| D14 | low | Money amounts mix proportional and tabular digits; amount inputs are plain text boxes (no keypad, no inline validation, no balance check). | send, pay, request, POS |
| D15 | low | Big payments have no confirm moment; success is a static "✓". No live update when money arrives (bell count only). | transfers, quick pay, POS |
| D16 | low | Auth page: password first, passkey as a secondary button below; no demo hint; marketing hero uses emoji feature icons. | `W5-before-public-signin-1440.png`, `W5-before-public-home-1440.png` |
| D17 | info | One 502 while W3 restarted `web` during the run (security@1024) — not a UI defect, re-checked after. | report |

All D1–D16 are fixed in W5; see `docs/upgrade/W5-ui.md` and the before/after index `docs/evidence/W5-index.md`.
