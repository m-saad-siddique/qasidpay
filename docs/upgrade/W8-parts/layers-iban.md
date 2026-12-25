# W8 layers - 8. IBAN check (ISO 13616 + MOD 97-10)

## What was wrong (attack before the fix)
* Payees (`Beneficiary`) had a shape regex only (`PK\d{2}[A-Z]{4}\d{16}`): any two "check digits" passed,
  so a single mistyped digit or two swapped digits went to the bank title fetch (an enumeration surface)
  and, for withdrawals, straight into a reserved payout.
* Withdrawals and top-ups (`BankingService.request_withdrawal!` / `request_topup!`) took **any** string:
  money was reserved in the ledger and the bank asked to pay a non-IBAN.
* Merchant `settlement_iban` (where every merchant payout lands) had **no validation at all**. The fuzz
  suite had stored `{"a" => [[...`, `["PK36…", "PK36…"]` and `1` through `POST /api/v1/accounts`
  (merchant ids 21, 27, 29 in the dev DB), and the demo merchant "Chai Corner" had a made-up checksum
  (`PK36MEZN0000001123456702` fails MOD 97).

## What was built
| Piece | Path |
|---|---|
| `Iban` module: `normalize`, `valid?(s, country:)`, `error` (short reason), `mod97`, `build(cc, bban)`, `Iban::Validator` | `app/models/iban.rb` |
| Payee: normalise + `validates_with Iban::Validator, country: "PK"` (replaces the shape-only regex) | `app/models/beneficiary.rb` |
| Merchant settlement IBAN: normalise + validate **whenever it is set or changed** (nil allowed) | `app/models/merchant.rb` |
| Withdrawal / top-up: `BankingService.checked_iban!` before any row, ledger entry or bank call | `app/services/banking_service.rb` |
| Onboarding form: a bad IBAN redirects with the reason (was a 500 on `create!`) | `app/controllers/biz/onboardings_controller.rb` |
| Seed fix: `PK36MEZN…` -> `PK40MEZN0000001123456702` (same BBAN, correct check digits), view placeholder too | `db/seeds.rb`, `app/views/biz/onboardings/new.html.erb` |
| Idempotent repair of stored rows | `db/seeds/w8_iban_fix.rb` |
| Tests (10) | `test/services/w8/layers_iban_test.rb` |
| Attacks `ly-i01..ly-i07` | `redteam/lib/layers_iban.rb` (`RT::Layers.iban(s, RT.fx)`) |

### Rules (in order, first failure is the message)
letters/digits only (after removing spaces, NBSP and dashes, upper-cased) · `CCkk` prefix · `country:`
pin (PK everywhere we pay out: Raast and settlement are domestic) · exact registry length for the country
(87-country table from the SWIFT IBAN Registry; PK = 24) · BBAN shape where we pay out (PK: 4 letters
bank code + **16 digits**) · ISO 7064 MOD 97-10 remainder must be 1 (computed piecewise, no bignum).

**PK account part = 16 digits, not 16!c.** The registry allows alphanumerics, but SBP's IBAN standard
uses a zero-padded numeric account number, and so did our pre-W8 rule (never weaken validation). It also
closes MOD 97's only single-substitution blind spot on this layout: a digit replaced by a letter turns one
digit into two, and the exhaustive test found 4 such collisions on the seed IBAN (0->O, 0->M, 0->Q, 4->K;
`0 -> O` is a realistic typo). With the digit rule all 23 x 35 single substitutions and all adjacent
transpositions are refused.

### Existing rows
Validation runs on create and whenever the IBAN changes, so a legacy bad row never blocks an unrelated
edit, and is never silently re-accepted on edit. `db/seeds/w8_iban_fix.rb` (`DRY=1` for a dry run) then:
fixes known sandbox seed values (only our own demo data: same BBAN, recomputed check digits), clears any
other invalid merchant settlement IBAN (audited `w8.iban_cleared` - a held payout beats a misdirected
one), and un-verifies invalid payees (`RaastService.send!` refuses unverified ones). It prints one JSON
line with `remaining_invalid` (0 after a run) and is safe to re-run. All 3 stored payees and all redteam /
bench / test IBANs already passed. Not changed: the payout fallback `PK00QASD0000000000000000` in
`PayoutsService` / `SettlementService` for merchants without a settlement IBAN (owned by the money/payout
work; it is never validated as a customer IBAN - flagged to the W8 layers lead).

## Attacks (`redteam/lib/layers_iban.rb`)
| id | attack | expected |
|---|---|---|
| ly-i01 | add a payee with one mistyped digit | refused "check digits do not match", no payee, bank not asked |
| ly-i02 | add a payee with two adjacent digits swapped | same |
| ly-i03 | web withdrawal of Rs 100 to a bad-checksum IBAN | refused, balance unchanged |
| ly-i04 | `POST /api/v1/accounts` with fuzz junk as settlement_iban (the stored fuzz finding) | 400 |
| ly-i05 | same with a well-formed PK IBAN whose checksum is wrong | 400 |
| ly-i06 | same with a valid **GB** IBAN for a PKR settlement | 400 |
| ly-i07 | control: valid IBAN, lower-case with spaces | 201, stored normalised |

## References
ISO 13616-1:2020 (IBAN structure, registry), ISO/IEC 7064:2003 MOD 97-10 (detects all single
substitutions and adjacent transpositions of digits); SWIFT IBAN Registry (lengths, PK = 24,
`PKkk bbbb cccc cccc cccc cccc`); State Bank of Pakistan IBAN implementation (BPRD circular No. 07 of
2012 + IBAN standard: 4-letter bank code, 16-digit account); EPC SEPA rulebooks (reject invalid IBANs at
capture, before the payment is initiated); confirmation of payee (UK Pay.UK CoP / SBP Raast title fetch)
runs only on a structurally valid IBAN; PCI DSS 4.0 6.2.4 / OWASP ASVS 5.0 V2 (validate input at the
business-logic layer, not just the form).

## How to run
```sh
bin/dlock docker compose --profile tools run --rm -q -v "$PWD:/rails" ci bash -c 'bin/rails db:create db:schema:load >/dev/null 2>&1; bin/rails test test/services/w8/layers_iban_test.rb'
docker compose exec -T web bin/rails runner db/seeds/w8_iban_fix.rb     # after the web image has the Iban module
docker compose exec -T web bin/rails runner 'p Iban.error("PK36SCBL0000001123456703")'
```
