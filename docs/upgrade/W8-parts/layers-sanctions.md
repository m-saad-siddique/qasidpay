# W8 layers - 7. Sanctions / PEP screening

Every name on the list is **invented**. No real person or organisation is listed.

## What was built

| Piece | Path |
|---|---|
| Sandbox watchlist (37 entries, 63 names incl. aliases) | `config/sanctions/sandbox_list.yml` (`version: 2026-12-21.1`) |
| List loader, names normalised once, reloaded when the file changes | `app/services/sanctions/list.rb` |
| Matcher: normalise, fold, Jaro-Winkler token set, squashed Levenshtein, DOB/nationality | `app/services/sanctions/matcher.rb` |
| Decisions, recording, freeze-for-review, daily rescreen | `app/services/sanctions_screening.rb` |
| Append-only decision record (name encrypted) | `app/models/screening_result.rb`, `db/migrate/20261221050010_create_screening_results.rb` (+ `db/structure.sql`) |
| Hooks | `RegistrationsController#create`, `KycService.submit!` (this also covers the mobile KYC route), `RaastService.add_beneficiary!`, `Biz::OnboardingsController#create`, `ConnectService.create_account!` (web + `POST /api/v1/accounts`) |
| Rescreen | `FinancialOpsJob` task `sanctions_rescreen` + `config/recurring.yml` `w8_sanctions_rescreen` (hourly. It does nothing unless the list version changed.) |
| Tests | `test/services/w8/layers_sanctions_test.rb` (14 tests) |
| Red-team attacks `ly-s01..ly-s09` | `redteam/lib/layers_sanctions.rb` (`RT::Layers.sanctions(s, RT.fx)`), oracle part `redteam/checks/layers_sanctions.part.rb` |

### List format
The list is modelled on three public lists: the UN Security Council Consolidated List (`QDi.`/`QDe.` reference numbers, a.k.a. with quality), the OFAC SDN list (program tags, strong and weak AKAs) and NACTA's Fourth Schedule / proscribed organisations (ATA 1997). A domestic and foreign PEP list sits beside them. Each entry has `uid`, `list`, `type` (individual or entity), `name`, `aliases[{name, quality}]`, `dob[]` (a full date or a year only, as on the UN list), `nationality[]`, `program` and `listed_on`. PEP entries also have `pep: true`. Changing `version` makes the next rescreen check every customer and merchant again.

### Matching
1. **Normalise.** NFKD plus diacritic stripping, then punctuation becomes spaces. Runs of single letters are joined back into one token (`L.L.C.` becomes `llc`, `G.G.X.` becomes `ggx`). These are removed:
   - honorifics: Mr, Haji, Syed, Sheikh, Mullah, Begum, Nawabzada, Justice (R) and others
   - kinship words: bin, ibn, binte, s/o, d/o
   - the Arabic article al-/el- and connectors ul/ud/ur
   - legal suffixes: Ltd, LLC, Co, Pvt
2. **Fold transliterations.** Mohd/Md become Muhammad. Abdul/Abdel/Abd al- become `abd` and are joined to the next token. -ullah/-ulla/-ollah/Ullah become `ulah`. Then `q->k`, `ph->f`, `ee->i`, `oo/ou->u`, `ei/ey->ai`, `iya->ia`, `o->u`, `e->a`, `y->i`, doubled letters are squeezed and a final -h is dropped. With these rules Hussain, Hussein and Husayn give one token, and so do Yusuf/Yousef, Qadir/Kadeer and Zia/Ziya.
3. **Score.** Each token is paired one-to-one with the best Jaro-Winkler match (pairs below 0.84 count as different words). Two coverage numbers come out of this:
   - how much of the **listed** name is matched (weight 60 %)
   - how much of the **query** is explained (weight 40 %)

   Common given names and Khan/Shah weigh 0.4. Generic business words (Exchange, Trading, Relief, Foundation) weigh 0.3. An unmatched common token weighs half that again, so padding a listed name with "Muhammad ... Khan" does not dilute the match. A squashed whole-string Levenshtein similarity catches spacing variants (Zia ul Haq vs Ziaulhaq). The higher of the two scores is used.
4. **Secondary identifiers.** Same DOB +0.08, same year +0.03, DOB more than 2 years apart -0.15. Nationality match +0.02, mismatch -0.05.
5. **Bands.** `>= 0.90` gives **block**. `>= 0.80` gives **review**. A PEP hit and a weak-AKA hit are never stronger than review. Weak AKAs only count at a score of 0.97 or more.

### What a hit does
| Where | block | review |
|---|---|---|
| Sign-up | 422, neutral message, no account | account opens, then is **frozen** (money out refused, money in still lands) with a RiskCase |
| KYC submission | application rejected ("identity could not be verified"), NADRA never called, account frozen (asset freeze), RiskCase | RiskCase, money out frozen until ops releases it |
| New payee (bank title or label) | refused with the neutral message, RiskCase for the payer | same (a payee is never saved on a possible match) |
| Merchant / connected account | refused with the neutral message (`409` on the API) | created **frozen** (payouts held), RiskCase |
| Daily rescreen (new list version) | existing customer/merchant frozen, RiskCase | same |

Ops clears a review with the existing case flow (`RiskCasesService.release!` / `close!`, audited, never on a case about yourself). Every decision, clears included, writes four records:
- an append-only `ScreeningResult`. A DB trigger plus an INSERT-only grant protect it. It stores the list version, entry uid, score and the screened name encrypted with Active Record encryption, plus an HMAC digest of the name.
- an `AuditLog` row `sanctions.<decision>`
- a `RiskAlert` on a hit
- the structured event `audit.sanctions_screened`, which carries ids, the list, the uid and the score, but never the name. `query_name` is also added to the log filter.

## Results (labelled sets, `bin/rails test test/services/w8/layers_sanctions_test.rb`)

| Set | Size | Precision | Recall | Notes |
|---|---|---|---|---|
| Tuning set `LABELLED` | 95 (57 hits / 38 clear) | 1.000 | 1.000 | 0 cases in the wrong block/review band |
| Held-out set (written after tuning, never tuned on) | 47 (24 / 23) | 0.960 | 1.000 | 1 FP: "Golden Gulf Exchange" vs listed "Golzar Gulf Exchange LLC" (golden ~ golzar JW 0.87) |

Sweep of the review threshold over both sets (142 names):

| review >= | precision | recall | FP | FN |
|---|---|---|---|---|
| 0.70 | 0.920 | 1.000 | 7 | 0 |
| 0.75 | 0.988 | 1.000 | 1 | 0 |
| **0.80 (chosen)** | **0.988** | **1.000** | 1 | 0 |
| 0.85 | 0.987 | 0.938 | 1 | 5 |
| 0.90 | 0.987 | 0.938 | 1 | 5 |

0.80 is the highest threshold that keeps recall at 1.0. A missed true match is a regulatory breach, while a false positive only costs an analyst a few minutes. This is the usual asymmetry in screening tuning (Wolfsberg FAQ on screening, 2019).

## Decisions and their references
- **Screening points and "without delay"**: FATF Recommendation 6 (targeted financial sanctions; UNSC 1267/1988/1373) and SBP AML/CFT/CPF Regulations (screening at onboarding and on every list update). The rescreen on a version change covers new designations for existing customers.
- **PEP = enhanced due diligence, not refusal**: FATF R.12. A PEP hit opens a review and never blocks.
- **Fuzzy matching with strong vs weak AKAs**: OFAC's guidance on screening and its SDN "weak AKA" note. A weak AKA alone is not treated as a match.
- **No tipping-off**: FATF R.21 and AMLA 2010 (Pakistan). The customer only ever sees "We could not complete this request. Please contact support." The tests and attacks check that no list or watchlist words leak into responses.
- **Record keeping**: FATF R.11. Decisions are append-only with the list version and score, and the name is encrypted (data minimisation).
- **Jaro-Winkler plus token set**: the standard pair in commercial name screening. Jaro-Winkler handles typos and prefix agreement. The token set handles word order and extra or missing tokens. Squashed Levenshtein handles spacing.

## Limits
- Names in Arabic or Urdu script are not transliterated. Queries are expected in Latin script, as the bank and NADRA return them.
- The list is a local YAML file, not a feed. A real deployment would pull the UN XML and OFAC SDN XML on a schedule, then bump `version`.

## How to run
```sh
bin/dlock docker compose --profile tools run --rm -q -v "$PWD:/rails" ci bash -c 'bin/rails db:create db:schema:load >/dev/null 2>&1; bin/rails test test/services/w8/layers_sanctions_test.rb'
bin/redteam layers          # attacks ly-s01..ly-s09 (via RT::Layers.sanctions), oracle part: out[:sanctions]
docker compose exec -T web bin/rails runner 'p SanctionsScreening.screen("Haji Qudrat Ullah Naseemkhel")'
```
