# W8 red team — QasidChain (validators, relayer, contracts)

Owner: W8-chain. Scope: the 4 Besu QBFT validators, `chain-relayer`, the two contracts, and the
chain/ledger seam (anchors, receipts). Everything ran against the live sandbox stack.
Disruptive drills ran under `bin/dlock`. Each drill has an EXIT trap that puts back 4 healthy
validators and the relayer. A reorg watcher (`redteam/chain/watch.rb`) records the hash at every
height on every node during each drill. Host load was high for the whole session: the 1-minute
load average ranged from 13 to 120, so every latency number below is labelled **busy-host**.

## Scoreboard

| # | Attack | Result | Evidence |
|---|---|---|---|
| 10 | Unauthenticated `qbft_proposeValidatorVote` from any RPC client (3 calls = a rogue validator) | **FAIL → fixed** (RPC auth) | `ch-rpc-02` |
| 10 | Validator RPC/P2P reachable from the shared `internal` network (and RPC from the P2P network) | **FAIL → fixed** (own `chain_rpc` network) | `ch-p2p-03`, `chx-01..02` |
| 6 | Unprotected (pre-EIP-155) tx accepted (`--strict-tx-replay-protection` defaults to off) | **FAIL → fixed** | `ch-rep-04` |
| 7 | Ledger block rewritten **after** its anchor was confirmed: the relayer did not notice and kept anchoring (only the verifier saw it) | **FAIL → fixed** (`Anchorer#audit!`) | `w8_relayer_attacks_test` |
| 7 | `reconcile!` compared the copy in `chain_anchors`, not the ledger block as it is now (a rewritten block could be re-confirmed) | **FAIL → fixed** | same |
| 9/5 | One forged receipt (stolen operator key, same ref, other amount) reverted the whole batch. The 149 innocent legs were marked failed forever. | **FAIL → fixed** (solo retry) | same |
| 6 | Nonce taken by a tx signed outside the relayer: the relayer's tx stayed "sent" forever, so receipts and anchors stalled silently | **FAIL → fixed** (`reclaim_foreign_nonces!`) | same |
| — | Harness: parallel `bin/redteam` runs shared `/tmp/rt.rb` in web; `report.rb` crashed on non-suite JSON | **fixed** | `bin/redteam`, `redteam/report.rb` |
| — | Drill helper `chain/scripts/pay.rb` (from W2): from the 14th payment on, the amount ended in 13 (the sandbox's magic `do_not_honor`), and one customer's wallet ran dry, so any run of 14 or more payments failed silently | **fixed** (amounts never end in 13 or 99, 50 customers rotate, low test wallets are topped up with an audited `Ledger.post!`) | `W8-chain-dos-run1/2.txt` vs `W8-chain-dos.txt` |
| — | Flaky `crypto_test` EIP-155 vector (random ECDSA `k`, so r is 31 bytes about 1 run in 128) | **fixed** | `test/services/chain/crypto_test.rb` |
| 1 | 1 / 2 / 3 of 4 validators SIGKILLed | PASS | `W8-chain-crash.txt` |
| 3 | Partition 3 \| 1, and a split where no side has quorum | PASS | `W8-chain-partition.txt` |
| 2 | Rogue peer, rogue "5th validator" genesis, insider with a real key on a modified config | PASS | `W8-chain-byzantine*.txt` |
| 2 | Garbage on devp2p (160 TCP sockets of junk, fake RLPx auth, 64 KB frames, slowloris), UDP junk | PASS | `ch-p2p-01/02` |
| 4 | Clock skew ±90 s on one validator (libfaketime in the JVM) | PASS | `W8-chain-clock.txt` |
| 5 | Fresh key / allowlisted-non-operator key writes anchors and receipts; contract role checks; rotation | PASS | `ch-key-*`, `W8-chain-keyrot.txt`, `W8-chain-dos.txt` |
| 6 | Replay of a mined tx, cross-chain replay both ways, two submitters with one key, lock bypass | PASS | `ch-rep-01..03`, tests |
| 8 | Same hash at every height on every node, through every drill | PASS (0 conflicts) | `W8-chain-watch-*.json` |
| 9 | Access control on all 11 state-changing functions, conflicts in every field, anchor gaps/forks/dups, batch edge cases | PASS | `w8_contracts_test.rb` |
| 10 | RPC batch of 5000, 12 MB body, 90-socket connection exhaustion, zero-gas floods | PASS | `ch-rpc-04/05`, `W8-chain-dos.txt` |
| 11 | Chain DB tamper on one node (bytes flipped, SST truncated or deleted) | PASS | `W8-chain-tamper.txt` |
| 12 | Instant settlement at 40 / 100 / 130 payments/s and at 100/s with a validator killed mid-run | PASS (correctness); busy-host latency | `W8-chain-load-*.json` |

Suites: `bin/redteam chain` passes **17/17** (`docs/evidence/W8-redteam-chain.{json,txt}`; oracle OK,
invariants OK). `bin/redteam chain_exposure` passes **3/3**. The baseline before the fixes was
4 FAIL / 12 PASS (`docs/evidence/W8-chain-baseline-before-fixes.{json,txt}`).
Tests: `test/services/chain/` passes **25 runs, 252 assertions, 0 failures** in the source-mounted ci. The 7 W8 relayer tests and the 6 W8 contract tests are new. After all the drills, `LedgerAudit.check(mode: "test")` is ok (0 unsealed), and `LedgerVerifier` is green in both test and live.

## Drill results (live sandbox, busy-host; the load at the start of each drill is in its evidence file)

Each drill ends with the chain oracle (`redteam/checks/chain.rb`). After every drill the oracle reported `ok: true`: the test and live anchors checked, 0 duplicate refs, anchors and nonces, 0 failed legs, 4 validators up and in the set. The reorg watch found **0 conflicting heights** in every drill: crash 71 heights, partition 48, byzantine 82, clock 153, tamper 160, dos 62 (earlier runs 387 and 558), load-outage 51.

- **Crash** (`W8-chain-crash.txt`, load 19):

  | Validators down | Chain | Payments | Receipts |
  |---|---|---|---|
  | 0 | normal | 5 | final, p50 945 ms |
  | 1 | kept producing (+4 blocks in 10 s) | 5 | final, p50 2.8 s |
  | 2 | halted (+0 blocks) | 5, all settled in the ledger | queued as `sent`; the ledger never waits on the chain |
  | 3 | halted (+0 blocks) | 5, all settled in the ledger | queued as `sent` |

  After the restart, the first block came 35 s later (QBFT round-change backoff). All 20 receipts were final 42 s after the restart, with 0 duplicates.
- **Partition** (`W8-chain-partition.txt`, load 33):
  - 3 | 1: the majority kept finalizing. 3 payments were final (p50 6.7 s busy-host, with round changes). The isolated node stalled 15 blocks behind. It re-peered and caught up 39 s after healing.
  - Split 1+2 | 3 | 4: no side had quorum, and the chain halted (+0 blocks) on every side. 3 payments were settled in the ledger with their receipts queued. Finality resumed 22 s after healing, and all 6 receipts were final.
- **Byzantine** (`W8-chain-byzantine.txt`, load 65–113):
  - A. A rogue peer with a fresh key and the real genesis.
  - B. A rogue whose genesis was edited to make itself a 5th validator.
  - C. An insider with validator 4's real key on a modified genesis (chainId 7999 plus an extra validator), replacing validator 4.

  In every case the honest validators kept their 3 or 2 peers. The validator set stayed at the 4 allowlisted validators. In C the chain kept finalizing with 3 honest validators, and 3 payments were final (p50 1.2 s).
- **Clock skew** (`W8-chain-clock.txt`): libfaketime in validator 4's JVM.

  | Skew | Validator 4's view | Chain | Receipt p50 |
  |---|---|---|---|
  | +90 s | believed 04:03:23 at real 04:01:54 | slowed to +5 blocks in 20 s (round changes) | 3.2 s |
  | −90 s | — | stayed live | 1.0 s |

  Neither skew caused a fork or a halt. Proposer counts stayed balanced (0x18–0x1a per validator), so the skewed node stayed in consensus.
- **Key rotation** (`W8-chain-keyrot.txt`): all 8 steps ran (see the runbook). The old operator `0x42e66b…d604` was replaced by `0x3ef3f7…0701`. Both contracts' grant/transfer and accept/revoke returned status `0x1`. After rotation, the old key gets "Sender account not authorized" from `send_raw` and `NotOperator()` from `eth_call`. The allowlist on all 4 nodes now holds only the new key. Afterwards, 5 payments were final (p50 2.6 s) and signed by the new key; the relayer reported `ready: operator 0x3ef3f7…`. The oracle was OK. **The live sandbox now runs on the rotated key.**
- **Chain DB tamper** (`W8-chain-tamper.txt`, load 28). With validator 4 stopped, the drill flipped bytes in one SST file, truncated another and deleted a third. The tampered node never became healthy and never served a corrupted head. It answered no RPC, and it is not a silent fork. Meanwhile the 3 honest validators kept finalizing, and 3 payments were final (p50 14.9 s busy-host). Recovery was a wipe plus a full sync from the peers: 535 s to the head on a busy host, with the same hash at height 34667 as the honest nodes.
- **Gas/DoS** (`W8-chain-dos.txt`, load 14; earlier runs, with the pay-helper bug, are in `-run1/-run2`):

  | Phase | Result | 20 payments during it |
  |---|---|---|
  | Baseline | — | p50 1.1 s |
  | 5000 txs from 5000 fresh, non-allowlisted keys (2632 tx/s) | all 5000 refused at the RPC edge ("Sender account not authorized"); the pool stayed at 0 | p50 846 ms |
  | Allowlisted non-operator partner calls `LedgerAnchor.anchor` | mined (its nonce was consumed), and the contract's `onlyOperator` reverts it (asserted in `w8_contracts_test`) | — |
  | The same partner floods 20000 zero-gas txs | all accepted and mined in about 60 s; the pool peaked at about 1250 per node | p50 910 ms, unchanged (the operator is a priority sender) |
  | Partner removed (hot reload) | its next tx is refused immediately | — |

  Earlier, under heavier host load, a removed sender's leftover queued txs stayed in the pool without being mined until they aged out (`-run1`). That is harmless: the 20000 pool limit and priority senders protect the operator.
- **Instant settlement under load** (`W8-chain-load.txt`, `W8-chain-load-{40ps,100ps,130ps,100ps-outage}.json`, `bench/results/w8_chain_*`):

  | Run | Host load | Paid | Settled in ledger / legs confirmed | Payments without a leg, double legs, duplicate settle entries | Finality p50 / p95 | Ledger settle p50 |
  |---|---|---|---|---|---|---|
  | 40/s | 20 | 1386 | 1386 / 1386 | 0 | 36.9 s / 55.4 s | 34.6 s |
  | 100/s | 30 | 1076 | 1076 / 1076 | 0 | 31.8 s / 49.9 s | 26.9 s |
  | 130/s | 29 | 382 | 382 / 382 | 0 | 139 s / 168 s | 73.1 s |
  | 100/s with validator 4 SIGKILLed at +20 s, restarted at +45 s | 29 | 1026 | 1026 / 1026 | 0 | 29.6 s / 41.3 s | 23.1 s |

  - **Correctness PASS in all 4 runs**: zero losses and zero duplicates. The killed validator did not change the result.
  - **The latency is not a chain number.** The host (load 20–30) could not generate the offered rate: k6 dropped most iterations, achieved only 11–15 paid/s, and the API's own p50 was 13–20 s. The finality figures are dominated by the ledger settlement queue (`ledger p50` ≈ finality p50), not by QBFT. When the chain's own path was measured unloaded (dos baseline), receipt finality was about 1 s.
  - The 40/100/130 rps numbers must be re-measured on a quiet host (load < 6). They are labelled **busy-host** in every JSON file.

## Fixes (every FAIL has a regression test or a suite attack that now passes)

- **chain/scripts/node.sh** (validators):
  - `--rpc-http-host` is the node's `chain_rpc` IP.
  - `--rpc-http-authentication-enabled`, with credentials in `chain_config/rpc-auth.toml` (bcrypt hash only).
  - `--rpc-http-api-methods-no-auth` lists only the read methods the app uses plus `eth_sendRawTransaction`.
  - The PERM API is on, behind authentication, for hot allowlist reloads.
  - `--strict-tx-replay-protection-enabled=true`.
  - `--tx-pool-priority-senders` is read from `chain_config/priority-senders`.
- **chain/scripts/dev.sh**: the same authentication and replay protection.
- **chain/scripts/healthcheck.sh**: reads the RPC address from `/tmp/rpc-host`.
- **chain/scripts/init.sh**: generates the admin credentials idempotently (the plaintext goes into the new `chain_admin` volume) and `priority-senders`.
- **chain/compose.yaml**:
  - New network `chain_rpc` (10.78.0.0/24, internal).
  - The validators are on `chain` and `chain_rpc` only. They left `internal`.
  - New volume `chain_admin`.
- **compose.yaml** (additive): web, jobs and chain-relayer (via `extends`) joined `chain_rpc`. `redteam-chain` joined `chain_rpc` too.
- **app/services/chain/anchorer.rb**:
  - `audit!` runs every 30 s from the relayer. It does a DB join over all anchors, plus `isAnchored` for the last 50 anchors and a random window of 25. A mismatch marks the anchor `failed`, which freezes the mode.
  - `reconcile!` now checks against `ledger_blocks.block_hash` and requires both copies to agree.
- **app/services/chain/settlement_writer.rb** and **submitter.rb**: a reverted multi-leg batch puts its legs back in the queue for `retry_solo!` (one leg per tx). A single leg that reverts is `failed`, and the verifier reports it.
- **app/services/chain/submitter.rb**:
  - `reclaim_foreign_nonces!` runs during `confirm_open!`. When a tx has no receipt, its nonce is below the mined nonce, and the 30 s grace has passed, the tx is closed as `reverted` with a SECURITY log line, and its anchors and legs are re-queued.
  - "nonce too low" now resets the cached nonce.
- **app/services/chain/relayer.rb**: calls `audit!`.

No contract change was needed. Every contract attack failed with the correct custom error (see Decisions).

## Tests added

- `test/services/chain/w8_relayer_attacks_test.rb` (7 tests, real chain-dev, real threads):
  - a forged ledger block freezes its mode, `reconcile!` does not re-confirm it, the verifier is red, and the other mode is unaffected;
  - a forged `chain_anchors` copy is caught;
  - a poisoned batch fails only its own leg;
  - a nonce taken by a foreign signature is recovered with every receipt written exactly once;
  - 2 submitters with one key produce 24 contiguous, unique nonces;
  - bypassing the advisory lock is refused by the unique index.
- `test/services/chain/w8_contracts_test.rb` (6 tests):
  - every state-changing function refuses a stranger;
  - the two-step ownership transfer and its hijack attempts;
  - anchor gaps, forks, duplicates, `EmptyHash`, `BadMode` and the genesis link;
  - settlement conflicts in every field, plus in-batch duplicates and conflicts (atomic);
  - an empty batch, a 150-leg batch within the relayer's gas budget, and a 400-leg out-of-gas batch that reverts as a whole;
  - a revoked operator, and an owner dropping its own operator role.

## Decisions

| Decision | Why | Trade-off |
|---|---|---|
| Validators get their own `chain_rpc` network (10.78.0.0/24, internal) and leave `internal` | A foothold in any app container (or the attacker box) could reach validator RPC and P2P. Now only web, jobs, chain-relayer and the red-team box are on `chain_rpc`, and P2P (`chain`) carries no RPC | One more network to keep in compose. A compromised web/jobs container can still read the chain, as before (the chain holds no PII) |
| RPC authentication on, with an allowlist of no-auth methods | `qbft_proposeValidatorVote` with no auth meant 3 calls could add a rogue validator. Now only the read methods the app uses plus `eth_sendRawTransaction` are open, and admin/QBFT-vote/PERM/txpool-content need a JWT | Ops tools must log in (`admin-rpc.sh`). The bcrypt hash sits in `chain_config`; the plaintext sits only in the `chain_admin` volume, which no long-running container mounts |
| `--strict-tx-replay-protection-enabled=true` on every node, dev too | Besu accepts pre-EIP-155 txs by default, and those replay on any chain that holds the same key | None for us: the relayer always signs with the chain id |
| `--tx-pool-priority-senders` = operator | Under a zero-gas flood from another allowlisted account, the operator's txs are not evicted from the pool | The file must be updated at key rotation (`perm.sh add` does it; it takes effect at each node's next restart) |
| Account allowlist changes via `perm_reloadPermissionsFromFile` (hot reload) | Key rotation and incident response do not need a validator restart, so quorum is never put at risk | The PERM API is enabled, behind authentication |
| `Anchorer#audit!` every 30 s, and a mismatch freezes that mode's anchoring | A ledger block rewritten after it was anchored was invisible to the relayer, which kept anchoring on top of the forgery | A full DB join, plus `isAnchored` on 75 anchors per pass. A false positive stops anchoring for that mode until an operator looks; that is the right way to fail for a ledger |
| A reverted multi-leg batch is retried one leg at a time (bulkhead) | One poisoned or conflicting leg used to fail 149 innocent legs forever | A poisoned batch costs up to 150 extra txs, capped at 20 per tick |
| A nonce consumed by a foreign signature is abandoned after 30 s and the work is re-queued, with a SECURITY log | Before, receipts and anchors stalled silently, with no alarm, when the key was used elsewhere | 30 s of extra latency in that (attack) case. The log line is the signal to rotate the key |
| No contract change | All 11 state-changing functions refused strangers with the correct custom error. The two-step ownership transfer held. Conflicts, gaps and forks reverted | — |
| 2+2 split drilled as 2 \| 1 \| 1 | Docker cannot put the two halves of one network on overlapping subnets. Cutting node 3 and node 4 off separately leaves no side with quorum (3), which is the property the 2+2 split tests | It is not literally two pairs of 2 |
| RPC connection exhaustion (80 active connections) accepted as a residual risk | With 90 sockets held, node1 refused new calls but the other 3 answered, and the relayer fails over across nodes. Only `chain_rpc` members can reach RPC at all | A compromised web/jobs container could make one node's RPC unavailable. A per-source limit would need a proxy in front of Besu |

## Runbook — rotating the relayer (operator) key

Run it with `bin/dlock redteam/chain/rotate-operator.sh`. The log is appended to `docs/evidence/W8-chain-keyrot.txt`. The order matters: there is always a working writer, and the old key ends with no power.

1. A new key is generated inside the `chain_signer` volume. It is never printed and never leaves Docker.
2. The new account is added to the node account allowlist and to `priority-senders` (`perm.sh add`, hot reload on all 4 validators).
3. The relayer is stopped. The ledger keeps settling through the `chain_sweep` job, and receipts queue in the outbox.
4. Using the OLD key: `grantOperator(new)` and `transferOwnership(new)` on both contracts.
5. Using the NEW key: `acceptOwnership()` and `revokeOperator(old)` on both contracts.
6. The key files are swapped and the relayer is started on the new key. Check for `ready: operator <new>` in its log. The queued receipts and anchors then catch up.
7. The old account is removed from the allowlist (`perm.sh remove`). A probe with the old key must be refused everywhere: `send_raw` gives "Sender account not authorized", and `eth_call` gives `NotOperator()`.
8. The old private key is destroyed.

**If the old key is compromised:** do step 7 first. Removing the account from the allowlist is instant and needs no key. Then run the full procedure. If the attacker has already taken ownership, the owner key is lost and the contracts must be redeployed. Ownership cannot move in one step (two-step transfer), so watch for an `OwnershipTransferStarted` or `OperatorGranted` event that ops did not start.

Ops tools:
- `redteam/chain/perm.sh list|add|remove`: manages the allowlist and priority senders, with hot reload.
- `redteam/chain/admin-rpc.sh <n> <method> '[params]'`: authenticated RPC on one validator.
- `redteam/chain/rotate_operator.rb` steps `grant|accept|probe|status`: the on-chain steps, run inside a throwaway ci container.

Signals to act on:
- `[chain] TAMPER?` in the relayer log: a ledger block no longer matches its anchor. Anchoring for that mode is frozen. Run `LedgerVerifier`, find the rewritten block, and restore it from backup.
- `SECURITY ... nonce N consumed by a tx this relayer did not sign`: the key was used elsewhere. Rotate it now.

## How to run

```sh
bin/redteam chain                        # 17 attacks from a rogue box on the P2P + RPC networks
bin/redteam chain_exposure               # 3 attacks from the plain attacker box (internal + edge)
bin/dlock redteam/chain/crash.sh         # also: partition, byzantine, clock, keyrot, tamper, dos, load
bin/dlock redteam/chain/load.sh 40 100 130   # + 100/s with validator 4 killed mid-run (SKIP_OUTAGE=1 to skip)
docker compose --profile tools run --rm -q -v "$PWD:/rails" ci bash -c \
  'bin/rails db:create db:schema:load >/dev/null 2>&1; bin/rails test test/services/chain/'
```
Each drill writes `docs/evidence/W8-chain-<drill>.txt`, and `W8-chain-watch-<drill>.json` (reorg watch).
The load drill writes `W8-chain-load-<rate>.json` (finality p50/p95/p99, duplicates, host load, busy/quiet label).
