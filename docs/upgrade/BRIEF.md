# QasidPay "best version" upgrade — brief for every agent

Read this whole file, then `CLAUDE.md`, before doing anything.

## The product
QasidPay is our own sandbox fintech (never brand it after any real company): a customer e-money wallet (send, QR scan/receive, requests, virtual debit card, pay-later credit) + a merchant payment gateway (API keys, payment intents, hosted checkout, counter QR, webhooks, settlement) + an ops console, on top of a double-entry ledger that Postgres itself protects (balanced-entry trigger, append-only triggers, no-overdraft CHECK, unique references), sealed every 5 s into SHA-256 Merkle blocks, checked by `LedgerVerifier`.

- App: `/Users/macbookpro/Documents/AI/AI Training/qasidpay` — Rails 8.1, Ruby 4.0, Postgres 17, Redis 7 (Rack::Attack only), Solid Queue/Cache/Cable, Caddy TLS, Hotwire (Turbo + Stimulus, importmap), strict CSP (no inline JS/CSS — new JS = Stimulus controller file).
- Sandbox bank: `banksim/` (Rack, chaos: duplicate/lost/delayed HMAC-signed callbacks).
- Course (HTML, built from the app): `/Users/macbookpro/Documents/AI/AI Training/qasidpay-course` (`src/sNN.html` → `python3 build.py`; `<pre data-src=…>` pulls code live from the app).
- Evidence so far: `docs/evidence/*` (benchmarks.json, tamper-test.txt, security-headers.txt). Backup of the pre-upgrade state: `../backups/qasidpay-pre-upgrade-2026-12-18.tgz`.

The owner wants the **best, most complete, advanced-level** version: world-class security, speed, visuals and interaction, every realistic payment scenario, and no "known gaps" lists — **implement things, don't list them**. If something truly can't exist locally (a real bank licence, real card network), build the most faithful simulation and say so in one line.

## Environment rules (hard)
1. **Everything runs in Docker. Never run Rails/Ruby/bundle on the host.** Stack: `docker compose up -d` → https://localhost:8443 (Caddy) ; banksim UI http://localhost:4000. Demo logins: `ayesha@qasidpay.test`, `bilal@qasidpay.test`, `hamza@qasidpay.test`, `ops@qasidpay.test`, password `sandbox-pass-2026`. Merchant "Chai Corner".
2. **Wrap every Docker-heavy command in `bin/dlock`** (other agents run in parallel): image builds, `up`/`restart` of app services, ci runs, benchmarks, migrations. E.g. `bin/dlock docker compose --profile tools build ci && bin/dlock docker compose --profile tools run --rm ci`. Quick reads (`ps`, `logs`, `exec … rails runner`) don't need the lock.
3. Images are built from source: after code changes rebuild (`bin/dlock docker compose build web` then `bin/dlock docker compose up -d web jobs`), and rebuild `ci` before running tests. Migrations: `bin/dlock docker compose run --rm migrate` (the migrator AppRole, the DB owner). `docker compose exec web bin/rails db:migrate` is refused by design: web/jobs use the DML-only `qasidpay_app` role.
4. App containers are **read-only** (tmpfs /tmp). `docker cp` into them fails; run scripts by piping: `docker compose exec -T web sh -c 'cat > /tmp/x.rb && bin/rails runner /tmp/x.rb' < local_file.rb`.
5. **Disk is tight (~10 GB free).** Prefer small/alpine images, remove images you stop using, never pull multi-GB tooling without need. Docker VM: 10 CPU / 14 GB RAM — set memory limits on JVM/heavy services. Don't touch other projects' containers, images or volumes (voicefill*, fde-ehr*, pgvector).
6. If Docker Desktop stopped: `open -a Docker`, wait, then `docker compose up -d`.
7. **No git commits/pushes**, no reading/printing `.env` or keys, never commit secrets. Don't put the owner's personal data anywhere.
8. Money rules in `CLAUDE.md` are non-negotiable (only `Ledger.post!` moves money, integer paisa, unique references, `transaction(requires_new: true)`, lock-then-check, idempotency keys on every money form/API, reversal = new entry). Use the repo skills in `.claude/skills/` (ledger-change, fintech-security-review, benchmark).

## Quality bar (definition of done for your workstream)
- Tests for every behaviour you add (test/services or test/integration; real threads for races). `bin/dlock docker compose --profile tools run --rm ci` → 0 failures, **Brakeman 0 warnings at -w2**.
- `LedgerVerifier.call(mode: "test")` and `"live"` all green after your changes (add new checks if you add new invariants).
- The running app still works end to end in a real browser (puppeteer-core + system Chrome is available at `/private/tmp/claude-501/s/401646865898/scratchpad/shots/node_modules`, Chrome at `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome`; use your own `userDataDir`, launch with `--ignore-certificate-errors`).
- Save proof to `docs/evidence/<workstream>-*.{txt,json,png}`. Write a short `docs/upgrade/<workstream>.md`: what you built, decisions (what the industry uses and why), how to run/verify it.
- Keep `CLAUDE.md` accurate if you add rules/commands (small additive edits).

## Workstreams and file ownership
Several agents work in this tree at once. Own your files; for shared files make **small additive edits and re-read the file immediately before editing** (others may have changed it). Never revert or "fix" another workstream's files — if their half-finished work breaks your test run, wait a few minutes and retry; mention it in your report.

| Workstream | Owns | Shared files it may extend |
|---|---|---|
| W1 Security & vault | `config/initializers/*security*`, auth/session/WebAuthn code, `deploy/`, vault service, DB roles, CI security tooling | Gemfile, compose.yaml, database.yml, routes.rb, Dockerfile, bin/ci-docker |
| W2 Chain (separate blockchain ledger + explorer + instant settlement) | `chain/` (incl. `chain/compose.yaml`), `app/services/chain/`, `app/jobs/chain_*`, `app/controllers/chain*`/`ops/chain*`, their views, chain tests | Gemfile, routes.rb, compose.yaml (`include:` only), config/recurring.yml, LedgerVerifier (add a check) |
| W3 Performance (later) | Puma/Postgres/PgBouncer tuning, indexes, partitioning, snapshots, caching | everything perf-related, after W1 |
| W4 Features (later) | new money features | services/models/controllers/views for them |
| W5 UI/UX (later) | CSS, layouts, Stimulus, all views' look | — |
| W6 Benchmarks + W7 Course (last) | bench/, course | — |

## Report back (final message, concise)
What you built (bullets), decisions with the industry reference, evidence file paths, test + Brakeman + verifier results, anything you could not finish and why, anything you noticed broken outside your scope.
