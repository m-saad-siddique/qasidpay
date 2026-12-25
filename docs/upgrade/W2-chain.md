# W2 — QasidChain: permissioned settlement chain with instant finality

The Postgres double-entry ledger is still the **legal book of record**. QasidChain is a
**tamper-evident settlement layer** next to it:

* every sealed `LedgerBlock` (hash chain of journal entries) is **anchored** on-chain;
* every instant settlement, refund claw-back and daily batch payout gets an **on-chain receipt**;
* anyone can check a receipt or an anchor in the explorer (`/chain`) against the ledger.

The ledger never waits for the chain. If the chain is down, money still moves and the
receipts are queued. They are written, with no duplicates, when the chain comes back.

## 1. Architecture

```
 customer pays                                    ops / merchants / public
      |                                                     |
      v                                                     v
 +-----------+  Ledger.post!   +------------------+   /chain, /ops/chain (Turbo Streams / polling)
 |  web/API  |---------------->|  Postgres 17     |<------------------------------+
 +-----------+  same DB tx:    |  journal_entries |                               |
      |         - payment      |  ledger_blocks   |          +-----------------------------+
      |         - settlement_  |  chain_settlements (outbox) |  ChainController / Explorer |
      | NOTIFY    state "due"  |  chain_anchors   |          +-----------------------------+
      | qasidchain             |  chain_txs (signed raw tx)  |             ^ eth_call / receipts
      v                        +------------------+          |             |
 +---------------------------------------------+    |        |             |
 | chain-relayer  (only holder of the signer)  |<---+        |             |
 |  settler thread: LISTEN -> InstantSettlementService.settle! (ledger, ms)|
 |  chain thread : outbox -> recordBatch(Leg[]) / anchor(...)  -> sign    |
 |                 nonce under advisory lock, raw tx stored BEFORE send    |
 |                 confirm receipts (batched JSON-RPC), resend identical tx|
 |  health thread: probe 4 nodes in parallel, mark down, heartbeat file    |
 +---------------------------------------------+                           |
      | eth_sendRawTransaction (failover across nodes)                     |
      v                                                                    |
 +------------------ chain network 10.77.0.0/24 (internal) ----------------+
 |  chain-node-1  chain-node-2  chain-node-3  chain-node-4   Besu 26.12, QBFT
 |  block period 1 s, zero gas, node + account allowlists, static peers
 |  contracts: LedgerAnchor  InstantSettlement  (Operated: owner + operators)
 +-------------------------------------------------------------------------+
```

**Settlement flow (instant merchant, e.g. Chai Corner):**
`confirm!` → `payment_intents.settlement_state = "due"` + `NOTIFY` → the relayer settler
posts `settle:instant:<pi>` (Dr merchant pending / Cr merchant settled, net of fee) and
inserts a `chain_settlements` leg in the same transaction → the chain thread batches up
to 150 legs into one `recordBatch` tx → a QBFT block is final once it is sealed (no
reorgs) → `finality_ms` is stored, and the receipt page shows **final**.
A 30 s `chain_sweep` recurring job is the safety net if NOTIFY is missed.

**Refunds after settlement** draw from `merchant:<id>:settled`. Any shortfall becomes
`merchant:<id>:receivable`, funded by `capital:advances`, so safeguarding
(trust ≥ owed) stays true. The shortfall is recovered on the next settlement, or by the
daily batch for daily merchants. Daily merchants keep the old batch flow, and the batch
payout gets a `kind=batch` receipt.

**Anchors:** `LedgerAnchor.anchor(mode, height, blockHash, prevHash, merkleRoot, n, sealedAt)`
rejects gaps (`HeightOutOfOrder`), forks (`PrevHashMismatch`) and duplicates. The relayer
enqueues missing heights with one `INSERT … SELECT`, so after downtime it catches up in
order. `reconcile!` compares the contract with the DB at boot; on any mismatch it marks
the anchor failed and freezes that mode.

**Verification:** `LedgerVerifier` has two new checks:
* `instant_settlement`: every settled payment has exactly one entry, and the account sums match.
* `chain_anchors`: `Chain::AnchorCheck` batch-reads `getAnchor` for every sealed block and
  compares hash, prev and merkle root. If the chain is unreachable the check is
  **skipped** (`nil`, shown as "skipped" in the ops console), not failed.

### Key decisions

| Decision | Why |
|---|---|
| Pure-Ruby Ethereum stack (keccak via OpenSSL, RLP, secp256k1 via OpenSSL EC, EIP-155, ABI) | No new gems and no native deps. About 600 lines, tested against known vectors. |
| Leader lock re-checked every 2 s | A DB restart silently drops the session lock. The relayer then exits and Docker restarts it, so there are never two writers. |
| One signer, one relayer process (advisory leader lock) | One nonce sequence, so there are no nonce races. The signed raw tx is stored before it is broadcast, so a resend sends the identical tx and cannot double-write. |
| Idempotent contracts (`ref` = sha256(mode:reference)) | A replayed identical leg emits `SettlementDuplicate`; a conflicting leg reverts. The unique business reference is still the last line of defence. |
| Micro-batches (`recordBatch(Leg[])`) | Throughput scales with blocks rather than txs. About 128k gas per tx, and gas is free. |
| Ops page: Turbo Streams over Solid Cable; public page: Stimulus polling (5 s) | Cable connections require an authenticated user, so anonymous visitors poll a cached `/chain/live`. |
| Signer key read from a file (`CHAIN_SIGNER_KEY_FILE`, volume `chain_signer`, ro) | W1 can move it to the vault (`secret/qasidpay/chain`) by changing only `Chain.signer`. |

## 2. Why Besu + QBFT

| Option | Verdict |
|---|---|
| **Public chains** (Ethereum L1/L2, Solana) | Finality is minutes on L1 and needs sequencer trust on L2. Fees are volatile. Settlement data would be public (merchant volumes), and there are regulatory issues with holding crypto for gas. Rejected. |
| **Hyperledger Fabric** | Mature and permissioned, but it needs a CA/MSP, an orderer cluster, and chaincode in Go or Java. Too heavy for the stack, and the EVM tooling and explorer story is weaker. |
| **Canton (Daml)** | Strong privacy and atomic multi-party workflows. It is the right tool when **several banks** share one ledger. It is commercial-heavy, and its JVM footprint is large. We have one operator, so it is overkill today. |
| **R3 Corda** | Point-to-point, with no global chain to "see" blocks in. Notary-based finality. Again aimed at multi-institution workflows. |
| **Besu + QBFT** ✅ | Apache-2, an enterprise Ethereum client (used in central-bank pilots). **Immediate finality** (BFT, no forks), 1 s blocks, zero-gas mode, node and account permissioning, standard JSON-RPC and Solidity. It tolerates f=1 faulty validator out of 4. Later, other banks could join as validators. |

## 3. Running and verifying

```sh
docker compose up -d                      # root compose includes chain/compose.yaml
docker compose logs -f chain-relayer      # deploys contracts on first run, then settles/anchors
open https://localhost:8443/chain         # public explorer;  /ops/chain for ops (live)
chain/bin/compile                         # solc 0.8.28 in Docker -> chain/build/contracts.json
chain/bin/resilience                      # 1-down / 2-down drill -> docs/evidence/W2-chain-resilience.txt
bin/bench instant_settlement && chain/bin/measure <since> W2-chain-bench-<name>
docker compose up -d chain-dev            # single-node dev chain the test suite uses (chainId 7338)
```

Verify in a Rails runner: `LedgerVerifier.call(mode: "live")` — `chain_anchors` must be true
(or nil only if the chain is down). On a receipt page, **Verify** recomputes the anchor
from the DB block and compares it with `getAnchor` on-chain.

**Reset the chain** (dev only). Stop the chain services, then remove the volumes
`qasidpay_chain_data_1..4`, `qasidpay_chain_dev_data`, `qasidpay_chain_config` and
`qasidpay_chain_signer`. Then remove the `chain_*` rows with a migration or console in
test only, and run `docker compose up -d`. `chain-init` regenerates genesis and keys
idempotently, and the relayer redeploys.

## 4. Measured (evidence in docs/evidence/W2-chain-*)

| Metric | Value |
|---|---|
| Settlement finality (payment success → receipt in a final block), 40 payments/s, 2362 payments | p50 **754 ms**, p95 **1580 ms**, p99 2.9 s |
| Client-side (k6: confirm → API shows `final`) | p95 **1.74 s** (target ≤ ~2 s met) |
| Ledger settlement (payment → settlement entry) | p50 14 ms, p95 589 ms |
| Anchor lag (block sealed → anchor final) | p50 1.3 s, p95 1.8 s |
| Duplicates | 0 settlement refs, 0 anchor heights |
| Validator memory | about 600 MiB each under load, so `mem_limit` was raised 640m → 896m (heap 384m). Data about 85 MB per node. |
| 100 payments/s (stress) | Degrades. Ledger settlement p95 10 s; chain finality adds only about 0.8 s on top. Bottleneck: each settlement debits the hot `merchant:pending` account, and `Ledger.post!` sums its history under the advisory lock. Next step: settle per merchant in micro-batches (one lock, one balance check). |

**Resilience** (`W2-chain-resilience.txt`):

| Scenario | Result |
|---|---|
| All 4 up | Finality p50 1.44 s. |
| 1 down | The chain continues. Finality is about 2.7 s, because of round changes when the dead node is the proposer. |
| 2 down | The chain halts (no quorum), as expected. The ledger still settled 5/5 instantly, and the receipts were queued. |
| Restart | Finalizing again after 41 s (QBFT round-change timer backoff). All queued receipts were confirmed, with 0 duplicates, and AnchorCheck was ok. |
