---
name: benchmark
description: Run QasidPay's k6 benchmark scenarios in Docker and compare against the saved baseline (docs/evidence/benchmarks.json). Use after performance-relevant changes (locking, ledger, queries, Puma/DB config).
---

1. Stack up: `docker compose up -d`; fixtures: `docker compose exec -T web bin/rails runner "$(cat bench/fixtures.rb)" | tail -1 > bench/fixtures.json`
2. Run in this order (each ~10–60 s): `bin/bench double_spend`, `bin/bench idempotency_storm`, `bin/bench throttle`, `bin/bench p2p_throughput`, `bin/bench hot_merchant -e RATE=150` (set `THROTTLE_API_PER_SECOND=1000` on web first).
3. Correctness gates (must hold exactly): double_spend → 5 ok / 45 NSF / final balance 0; idempotency_storm → exactly 1 transfer; throttle → ~50 allowed per second.
4. Performance: compare med/p95/p99 and rps with the baseline; flag >20% regressions.
5. Afterwards: `LedgerVerifier.call(mode: "test")` all green, and ghost-row check = 0.
6. Note: 422 `risk_velocity` errors under random load are the AML rule working, not failures.
