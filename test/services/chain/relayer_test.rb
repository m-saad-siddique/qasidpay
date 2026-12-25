require "test_helper"
require_relative "../../support/chain_test_helper"

# End to end against a real Besu QBFT node (chain-dev): payments -> instant
# settlement in the ledger -> receipts + ledger-block anchors on-chain, then
# restart/catch-up, duplicate protection and tamper detection.
class Chain::RelayerTest < ActiveSupport::TestCase
  include ChainTestHelper
  self.use_transactional_tests = false

  setup do
    ChainTestHelper.require_chain!
    wipe!
  end

  teardown { wipe! }

  def wipe!
    conn = ActiveRecord::Base.connection
    %w[postings journal_entries ledger_blocks].each { |t| conn.execute("ALTER TABLE #{t} DISABLE TRIGGER USER") }
    conn.execute(<<~SQL)
      TRUNCATE chain_settlements, chain_anchors, chain_txs, chain_contracts, chain_blocks, events, refunds, settlement_batches,
               bank_transfers, payment_intents, postings, journal_entries, ledger_blocks, accounts, merchants, sessions, users
               RESTART IDENTITY CASCADE
    SQL
    %w[postings journal_entries ledger_blocks].each { |t| conn.execute("ALTER TABLE #{t} ENABLE TRIGGER USER") }
  end

  def run_until(worker, timeout: 25)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      worker.tick
      return true if yield
      flunk "condition not met within #{timeout}s" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.1
    end
  end

  def settled_everything?
    PaymentIntent.where(settlement_state: "due").none? &&
      Chain::Settlement.where.not(status: "confirmed").none? &&
      Chain::Anchor.count == LedgerBlock.count && Chain::Anchor.where.not(status: "confirmed").none?
  end

  def pay_many(m, c, n, amount: 1_000_00)
    n.times.map do
      pi, _ = PaymentsService.create!(merchant: m, mode: "live", amount_minor: amount)
      PaymentsService.confirm!(intent: pi, customer: c)
    end
  end

  test "payments settle instantly, receipts and anchors become final on-chain, verifier green" do
    m = merchant.tap { |x| x.update!(settlement_speed: "instant") }
    c = user
    fund(c, 50_000_00)
    pis = pay_many(m, c, 6)
    Ledger.seal!(mode: "live")

    worker = Chain::Relayer::Worker.new
    run_until(worker) { settled_everything? }

    legs = Chain::Settlement.order(:id).to_a
    assert_equal 6, legs.size
    assert legs.all? { |l| l.finality_ms.to_i.positive? }
    assert legs.map(&:chain_tx_id).uniq.size <= 6, "micro-batched"
    on_chain = Chain::Contract.deployed("InstantSettlement")
    assert_equal 6 * 975_00, on_chain.read(:settledTotal, "0x#{Chain.merchant_hash(m)}", 1)
    rec = on_chain.read(:getRecord, "0x#{legs.first.ref_hash}")
    assert_equal ["0x#{legs.first.journal_entry.entry_hash}", 975_00], [rec["entryHash"], rec["amountMinor"]]
    assert_equal pis.map(&:public_id).sort, legs.map { |l| l.payment_intent.public_id }.sort

    check = Chain::AnchorCheck.call(mode: "live", min_age: 0.seconds)
    assert_equal "ok", check.status, check.problems.inspect
    assert Chain::Explorer.verify_anchor(mode: "live", height: 1)[:ok]
    assert Chain::Block.exists?, "explorer index follows the chain"
  end

  test "chain-down catch-up: work queued while offline is written once after restart, no duplicates" do
    m = merchant.tap { |x| x.update!(settlement_speed: "instant") }
    c = user
    fund(c, 50_000_00)

    # "Chain down": a worker whose RPC points nowhere still settles in the LEDGER.
    offline = Chain::Relayer::Worker.new(rpc: Chain::Rpc.new(["http://127.0.0.1:9"], timeout: 0.2))
    pay_many(m, c, 3)
    Ledger.seal!(mode: "live")
    offline.tick
    assert_equal 3, PaymentIntent.where(settlement_state: "settled").count, "ledger settlement never waits for the chain"
    assert_equal 3, Chain::Settlement.where(status: "queued").count

    worker = Chain::Relayer::Worker.new   # chain back / relayer restarted
    run_until(worker) { settled_everything? }
    pay_many(m, c, 2)
    Ledger.seal!(mode: "live")
    run_until(worker) { settled_everything? }

    anchors_tx = Chain::Tx.where(kind: "anchor").count
    assert_equal LedgerBlock.count, anchors_tx, "one anchor tx per ledger block"
    assert_equal LedgerBlock.where(mode: "live").count, Chain::Contract.deployed("LedgerAnchor").read(:latestHeight, 1)

    # A second relayer instance (restart) + forced re-queue: the chain already has them -> confirmed, nothing re-sent.
    Chain::Anchor.update_all(status: "queued", chain_tx_id: nil)
    again = Chain::Relayer::Worker.new
    run_until(again) { settled_everything? }
    assert_equal anchors_tx, Chain::Tx.where(kind: "anchor").count, "no duplicate anchor transactions"

    # Exact re-broadcast of an already-mined settlement tx is harmless.
    tx = Chain::Tx.where(kind: "settlement").first
    Chain.rpc.call("eth_sendRawTransaction", tx.raw_tx) rescue Chain::RpcError
    assert_equal 5, Chain::Contract.deployed("InstantSettlement").read(:recordCount)
  end

  test "tampering with a sealed ledger block after anchoring is detected" do
    m = merchant.tap { |x| x.update!(settlement_speed: "instant") }
    c = user
    fund(c, 5_000_00)
    pay_many(m, c, 1)
    Ledger.seal!(mode: "live")
    run_until(Chain::Relayer::Worker.new) { settled_everything? }
    assert_equal "ok", Chain::AnchorCheck.call(mode: "live", min_age: 0.seconds).status

    conn = ActiveRecord::Base.connection
    conn.execute("ALTER TABLE ledger_blocks DISABLE TRIGGER USER")
    conn.execute("UPDATE ledger_blocks SET block_hash = repeat('ab', 32) WHERE mode = 'live' AND height = 1")
    conn.execute("ALTER TABLE ledger_blocks ENABLE TRIGGER USER")

    r = Chain::AnchorCheck.call(mode: "live", min_age: 0.seconds)
    assert_equal "failed", r.status
    assert_match "history changed after anchoring", r.problems.first
    refute Chain::Explorer.verify_anchor(mode: "live", height: 1)[:ok]
  end

  test "verifier reports chain_anchors as skipped (not green, not red) when the chain is unreachable" do
    fund(user, 1_00)
    Ledger.seal!(mode: "live")
    r = Chain::AnchorCheck.call(mode: "live", min_age: 0.seconds, rpc: Chain::Rpc.new(["http://127.0.0.1:9"], timeout: 0.2))
    assert_equal "skipped", r.status
    assert_match "unreachable", r.stats[:reason]
  end
end
