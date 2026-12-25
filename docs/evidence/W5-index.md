# W5 evidence index

Before: `W5-before/W5-before-<persona>-<route>-<width>.png` (old UI, 210 views). After: `W5-final/W5-<persona>-<route>-<width>.png` (1440 + 390 for every route, `-dark` for key screens; 1024 was checked by the script, PNGs dropped to save disk). Machine reports: `W5-before/W5-before-report.json`, `W5-final/W5-report.json` (all 70 routes × 1440/1024/390), `W5-final/W5-report-dark.json`, `W5-perf.json` (warm-cache web vitals, 2nd load).

## Automated checks, before → after (signed-in + public routes, 3 widths)

| check | before | after |
|---|---|---|
| page views checked (HTTP 200) | 197 | 210 |
| views with sidebar overflow (D1) | 109 | 0 |
| views with horizontal scroll (D6) | 8 | 0 |
| views with console/CSP errors | 2 | 1 |
| views with unlabeled fields (D8) | 36 | 0 |
| views with detached checkboxes (D4) | 15 | 0 |
| touch targets < 24 px at 390 (D9) | 119 | 12 |
| emoji used as icons (D3) | 2225 | 24 |

Notes: the 1 remaining error is a 502 on `/icon.svg` while another workstream restarted `web` mid-run (re-checked: page fine). The 24 remaining emoji are **user data** (transfer notes like "Books 📚"), not UI icons. Touch targets: the after-run counts a checkbox/radio inside a ≥ 24 px label as passing (the label is the hit area); the remaining 12 (toast close, landing/tx text links) got padding in the final CSS. Dark mode: 20 views, 0 problems (`W5-final/W5-report-dark.json`).
| views with CLS > 0.05 | 0 | 0 |

## Before / after pairs

| defect | before | after |
|---|---|---|
| D1 sidebar invisible below the fold | [W5-before/W5-before-hamza-biz-dashboard-1440.png](W5-before/W5-before-hamza-biz-dashboard-1440.png) | [W5-final/W5-hamza-biz-dashboard-1440.png](W5-final/W5-hamza-biz-dashboard-1440.png) |
| D1 | [W5-before/W5-before-ayesha-card-1440.png](W5-before/W5-before-ayesha-card-1440.png) | [W5-final/W5-ayesha-card-1440.png](W5-final/W5-ayesha-card-1440.png) |
| D1 | [W5-before/W5-before-ops-ops-console-1440.png](W5-before/W5-before-ops-ops-console-1440.png) | [W5-final/W5-ops-ops-console-1440.png](W5-final/W5-ops-ops-console-1440.png) |
| D2 no navigation on phones | [W5-before/W5-before-ayesha-wallet-390.png](W5-before/W5-before-ayesha-wallet-390.png) | [W5-final/W5-ayesha-wallet-390.png](W5-final/W5-ayesha-wallet-390.png) |
| D2 | [W5-before/W5-before-hamza-biz-dashboard-390.png](W5-before/W5-before-hamza-biz-dashboard-390.png) | [W5-final/W5-hamza-biz-dashboard-390.png](W5-final/W5-hamza-biz-dashboard-390.png) |
| D3 flat 34-link IA, emoji icons | [W5-before/W5-before-ayesha-wallet-1440.png](W5-before/W5-before-ayesha-wallet-1440.png) | [W5-final/W5-ayesha-wallet-1440.png](W5-final/W5-ayesha-wallet-1440.png) |
| D4 detached checkboxes | [W5-before/W5-before-hamza-biz-links-1440.png](W5-before/W5-before-hamza-biz-links-1440.png) | [W5-final/W5-hamza-biz-links-1440.png](W5-final/W5-hamza-biz-links-1440.png) |
| D5 header wrapping | [W5-before/W5-before-ayesha-wallet-390.png](W5-before/W5-before-ayesha-wallet-390.png) | [W5-final/W5-ayesha-wallet-390.png](W5-final/W5-ayesha-wallet-390.png) |
| D6 horizontal scroll at 1024 | [W5-before/W5-before-ops-ops-console-1024.png](W5-before/W5-before-ops-ops-console-1024.png) | [W5-final/W5-ops-ops-console-1440.png](W5-final/W5-ops-ops-console-1440.png) |
| D6 | [W5-before/W5-before-public-chain-1024.png](W5-before/W5-before-public-chain-1024.png) | [W5-final/W5-public-chain-1440.png](W5-final/W5-public-chain-1440.png) |
| D7 uneven card heights | [W5-before/W5-before-ayesha-card-1440.png](W5-before/W5-before-ayesha-card-1440.png) | [W5-final/W5-ayesha-card-1440.png](W5-final/W5-ayesha-card-1440.png) |
| D8 unlabeled fields | [W5-before/W5-before-ayesha-quick-pay-1440.png](W5-before/W5-before-ayesha-quick-pay-1440.png) | [W5-final/W5-ayesha-quick-pay-1440.png](W5-final/W5-ayesha-quick-pay-1440.png) |
| D13 charts | [W5-before/W5-before-ayesha-insights-1440.png](W5-before/W5-before-ayesha-insights-1440.png) | [W5-final/W5-ayesha-insights-1440.png](W5-final/W5-ayesha-insights-1440.png) |
| D14 amount entry | [W5-before/W5-before-ayesha-send-390.png](W5-before/W5-before-ayesha-send-390.png) | [W5-final/W5-ayesha-send-390.png](W5-final/W5-ayesha-send-390.png) |
| D16 auth: passkey first | [W5-before/W5-before-public-signin-1440.png](W5-before/W5-before-public-signin-1440.png) | [W5-final/W5-public-signin-1440.png](W5-final/W5-public-signin-1440.png) |
| D16 landing | [W5-before/W5-before-public-home-1440.png](W5-before/W5-before-public-home-1440.png) | [W5-final/W5-public-home-1440.png](W5-final/W5-public-home-1440.png) |
| checkout | [W5-before/W5-before-public-checkout-open-public-390.png](W5-before/W5-before-public-checkout-open-public-390.png) | [W5-final/W5-public-checkout-open-public-390.png](W5-final/W5-public-checkout-open-public-390.png) |
| ops approvals | [W5-before/W5-before-ops2-ops-approvals-1440.png](W5-before/W5-before-ops2-ops-approvals-1440.png) | [W5-final/W5-ops2-ops-approvals-1440.png](W5-final/W5-ops2-ops-approvals-1440.png) |

## Interactions and themes

- `W5-interactions.txt` — palette intents, hold-to-confirm sheet, live toast + balance frame reload, theme cookie, chart keyboard focus, phone keypad.
- `W5-palette-intent-1440.png`, `W5-hold-confirm-sheet-1440.png`, `W5-live-toast-1440.png`, `W5-keypad-390.png`
- Dark mode: `W5-final/W5-*-dark.png` (home, send, card, insights, activity, merchant overview, ops overview, styleguide, sign-in, checkout).
