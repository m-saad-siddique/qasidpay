---
name: ledger-change
description: Use for ANY change that creates, moves, reverses or displays money in QasidPay (new payment type, fee, refund, payout, card, credit, settlement). Walks through accounts, entries, locking, idempotency, tests and verification.
---

# Ledger change checklist

1. **Write the entries first, in plain words.** For each step of the flow, list `Dr <account> / Cr <account> amount`. Check: debits = credits, every account exists in `Account::SYSTEM` or a factory method, the kind (asset/liability/revenue/equity) is right.
2. **Safeguarding.** Does the flow change what we owe customers (liabilities) without changing `bank:trust`? If yes, fund it (see CreditService) or the verifier's safeguarding check will fail.
3. **Reference.** Choose a unique, deterministic `reference` per step (e.g. `card:<auth id>:hold`). Retries must reuse it.
4. **Locking.** Which balances are checked? Check them under lock. Hot account? Credits lock-free, debits advisory-locked (already handled by `Ledger.post!` when `track_balance: false`).
5. **Transactions.** Wrap row creation + `Ledger.post!` in `transaction(requires_new: true)`. Rescue `Ledger::InsufficientFunds` OUTSIDE that block.
6. **State machine.** If the flow has states (held → captured), lock the row (`lock!`), check the current state, make the transition idempotent (second call returns the same result).
7. **API.** Money-moving endpoint? Wrap in `idempotent(scope)`; return errors as `[status, body]` so they are stored too.
8. **Tests** (test/services): happy path, insufficient funds, double call, and a concurrency test with real threads if two requests can race.
9. **Verify.** `docker compose --profile tools run --rm ci` then in the app container `LedgerVerifier.call(mode: "test")` → all checks true.
10. **Benchmark** if the flow touches a shared account: add/adjust a k6 scenario (skill `benchmark`).
