require "test_helper"
require_relative "../../support/chain_test_helper"

# W8 red team - relayer-side attacks against a real Besu QBFT node (chain-dev):
#   * forged anchor (ledger block rewritten AFTER its anchor was confirmed) -> audit! freezes the mode
#   * poisoned settlement batch (stolen operator key pre-writes a conflicting receipt) -> only that
#     leg fails, the innocent legs of the same batch still get their receipts
#   * nonce stolen by a tx signed outside the relayer -> the stuck tx is abandoned, work re-sent
#   * two submitters with one key at the same time (with and without the advisory lock)
# Each test uses its OWN fresh operator key and contracts, so runs never interfere.
class Chain::W8RelayerAttacksTest < ActiveSupport::TestCase
  include ChainTestHelper
  self.use_transactional_tests = false

  setup do
    ChainTestHelper.require_chain!
    wipe!
    @key = Chain::Key.new(SecureRandom.hex(32))
  end

  teardown do
    Chain::Submitter.foreign_nonce_grace = 30.seconds
    wipe!
  end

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

  def worker = Chain::Relayer::Worker.new(key: @key)

  def run_until(w, timeout: 40)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      w.tick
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

  def shop_and_customer(funds = 50_000_00)
    m = merchant.tap { |x| x.update!(settlement_speed: "instant") }
    c = user
    fund(c, funds)
    [m, c]
  end

  # A raw tx signed with `key` and sent straight to the node - it never touches chain_txs.
  def send_outside_relayer(key, to:, data: "".b, nonce: nil)
    nonce ||= Chain.rpc.call("eth_getTransactionCount", key.address, "pending").to_i(16)
    signed = Chain::Transaction.sign(key:, chain_id: Chain.chain_id, nonce:, to:, data:, gas: 1_000_000)
    Chain.rpc.call("eth_sendRawTransaction", signed.raw)
    wait_receipt(signed.hash)
  end

  test "forged anchor: a ledger block rewritten after anchoring is flagged by audit!, the mode freezes, the verifier is red" do
    m, c = shop_and_customer
    pay_many(m, c, 1)
    Ledger.seal!(mode: "live")
    w = worker
    run_until(w) { settled_everything? }
    assert_equal "ok", Chain::AnchorCheck.call(mode: "live", min_age: 0.seconds).status

    conn = ActiveRecord::Base.connection
    conn.execute("ALTER TABLE ledger_blocks DISABLE TRIGGER USER")
    conn.execute("UPDATE ledger_blocks SET block_hash = repeat('ab', 32) WHERE mode = 'live' AND height = 1")
    conn.execute("ALTER TABLE ledger_blocks ENABLE TRIGGER USER")

    anchorer = Chain::Anchorer.new(submitter: Chain::Submitter.new(key: @key))
    assert_equal 1, anchorer.audit!, "the confirmed anchor whose DB block changed is flagged"
    assert_equal "failed", Chain::Anchor.find_by(mode: "live", height: 1).status
    assert_includes anchorer.frozen_modes, "live"

    # reconcile! must NOT quietly re-confirm it (the contract still holds the ORIGINAL hash,
    # which equals the copy in chain_anchors - only the ledger_blocks row was rewritten).
    anchorer.reconcile!
    assert_equal "failed", Chain::Anchor.find_by(mode: "live", height: 1).status, "reconcile compares with the ledger block as it is now"

    # Frozen: new live blocks are queued but never sent on top of a rewritten history.
    pay_many(m, c, 1)
    Ledger.seal!(mode: "live")
    # the worker scans for new blocks at most once a second, and a tick can end early on an RPC
    # error under load: wait for the scan, then give it more ticks to (wrongly) send it
    run_until(w, timeout: 30) { Chain::Anchor.where(mode: "live", height: 2).exists? }
    5.times { w.tick; sleep 0.2 }
    assert Chain::Anchor.where(mode: "live", height: 2, status: "queued").exists?,
           "height 2 waits while the mode is frozen (anchors: #{Chain::Anchor.where(mode: "live").order(:height).pluck(:height, :status).inspect})"
    assert_equal 1, Chain::Contract.deployed("LedgerAnchor").read(:latestHeight, 1)

    check = Chain::AnchorCheck.call(mode: "live", min_age: 0.seconds)
    assert_equal "failed", check.status
    assert_match "history changed after anchoring", check.problems.join(" ")
    refute LedgerVerifier.call(mode: "live").ok, "the ledger verifier is red too"
    assert_equal "ok", Chain::AnchorCheck.call(mode: "test", min_age: 0.seconds).status, "only the tampered mode is affected"
  end

  test "a lagging RPC node (latestHeight 0) never re-queues a tampered anchor: the mode stays frozen" do
    m, c = shop_and_customer
    pay_many(m, c, 1)
    Ledger.seal!(mode: "live")
    run_until(worker) { settled_everything? }
    conn = ActiveRecord::Base.connection
    conn.execute("ALTER TABLE ledger_blocks DISABLE TRIGGER USER")
    conn.execute("UPDATE ledger_blocks SET block_hash = repeat('ef', 32) WHERE mode = 'live' AND height = 1")
    conn.execute("ALTER TABLE ledger_blocks ENABLE TRIGGER USER")
    anchorer = Chain::Anchorer.new(submitter: Chain::Submitter.new(key: @key))
    assert_equal 1, anchorer.audit!
    stale = anchorer.contract
    real_read = stale.method(:read)
    stale.define_singleton_method(:read) { |fn, *args, **kw| fn == :latestHeight ? 0 : real_read.call(fn, *args, **kw) }
    anchorer.reconcile!
    assert_equal "failed", Chain::Anchor.find_by(mode: "live", height: 1).status, "tamper evidence is never re-queued"
    assert_includes anchorer.frozen_modes, "live"
  end

  test "forged anchor copy: chain_anchors.block_hash rewritten (ledger intact) is flagged too" do
    m, c = shop_and_customer
    pay_many(m, c, 1)
    Ledger.seal!(mode: "live")
    run_until(worker) { settled_everything? }
    Chain::Anchor.where(mode: "live", height: 1).update_all(block_hash: "cd" * 32)
    anchorer = Chain::Anchorer.new(submitter: Chain::Submitter.new(key: @key))
    assert_equal 1, anchorer.audit!
    anchorer.reconcile!
    assert_equal "failed", Chain::Anchor.find_by(mode: "live", height: 1).status
  end

  test "poisoned batch: a receipt pre-forged with a stolen operator key fails ONLY its own leg" do
    m, c = shop_and_customer
    thief = Chain::Key.new(SecureRandom.hex(32))
    # chain + contracts up, thief gets the operator role (= a stolen operator-role key)
    w = worker
    w.tick
    settle = Chain::Contract.deployed("InstantSettlement")
    transact(settle, :grantOperator, thief.address, key: @key)

    offline = Chain::Relayer::Worker.new(key: @key, rpc: Chain::Rpc.new(["http://127.0.0.1:9"], timeout: 0.2))
    pay_many(m, c, 4)
    offline.tick   # ledger settles, 4 legs queued
    legs = Chain::Settlement.order(:id).to_a
    assert_equal 4, legs.size
    victim = legs[1]
    forged = victim.leg.merge("amountMinor" => victim.amount_minor + 1)   # same ref, different amount
    r = send_outside_relayer(thief, to: settle.address, data: settle.call_data(:record, forged))
    assert_equal "0x1", r["status"], "the thief's forged receipt landed first"

    run_until(w) { Chain::Settlement.where(status: %w[queued sent]).none? }
    assert_equal %w[confirmed confirmed confirmed], (legs - [victim]).map { |l| l.reload.status }, "innocent legs of the poisoned batch still get receipts"
    assert_equal "failed", victim.reload.status, "the conflicting leg fails on its own"
    reverted = Chain::Tx.where(kind: "settlement", status: "reverted").to_a
    assert(reverted.any? { |t| t.items_count == 4 }, "the original 4-leg batch reverted")
    assert(reverted.any? { |t| t.items_count == 1 && t.revert_reason.to_s.include?("ConflictingRecord") })
    Ledger.seal!(mode: "live")   # AnchorCheck only reports once there is a sealed block to check
    check = Chain::AnchorCheck.call(mode: "live", min_age: 0.seconds)
    assert_match "1 settlement receipts reverted", check.problems.join(" "), "the verifier reports the forged receipt"
  end

  test "a nonce consumed outside the relayer (key used elsewhere) no longer stalls receipts for ever" do
    Chain::Submitter.foreign_nonce_grace = 1.second
    m, c = shop_and_customer
    w = worker
    pay_many(m, c, 2)
    Ledger.seal!(mode: "live")
    run_until(w) { settled_everything? }

    # Someone signs with the operator key outside the relayer: the chain nonce moves, the DB does not.
    3.times { send_outside_relayer(@key, to: "0x" + "11" * 20) }
    pay_many(m, c, 3)
    Ledger.seal!(mode: "live")
    run_until(w, timeout: 60) { settled_everything? }

    abandoned = Chain::Tx.where(status: "reverted").where("revert_reason LIKE ?", "%consumed by a tx this relayer did not sign%")
    assert abandoned.exists?, "the stuck tx is closed with a loud reason"
    assert_equal 0, Chain::Tx.open.count
    assert_equal 5, Chain::Contract.deployed("InstantSettlement").read(:recordCount), "every receipt exactly once"
    assert_equal 0, Chain::Settlement.group(:reference).having("count(*) > 1").count.size
  end

  test "two submitters with the same key at once: the advisory lock + unique index give one tx per nonce" do
    to = "0x" + "22" * 20
    errors = Queue.new
    gate = Queue.new
    threads = 2.times.map do
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          sub = Chain::Submitter.new(key: @key)
          gate.pop
          12.times do
            sub.submit!(kind: "test", to:, data: "".b, gas: 30_000)
          rescue ActiveRecord::RecordNotUnique
            errors << :dup
            retry
          end
        end
      end
    end
    2.times { gate << :go }
    threads.each(&:join)
    nonces = Chain::Tx.where(from_address: @key.address).order(:nonce).pluck(:nonce)
    assert_equal (0...24).to_a, nonces, "contiguous, unique nonces (collisions retried: #{errors.size})"
    wait_receipt(Chain::Tx.where(from_address: @key.address).order(:nonce).last.tx_hash)
    assert_equal 24, Chain.rpc.call("eth_getTransactionCount", @key.address, "latest").to_i(16)
  end

  # What if someone bypasses the advisory lock (a second process with its own copy of the code)?
  class UnlockedSubmitter < Chain::Submitter
    def submit!(kind:, to:, data:, gas:, items_count: 1)
      tx = Chain::Tx.transaction(requires_new: true) do
        nonce = sync_nonce   # no advisory lock, no cached nonce: the race the lock exists for
        sleep 0.05
        signed = Chain::Transaction.sign(key:, chain_id:, nonce:, to:, data:, gas:)
        Chain::Tx.create!(chain_id:, kind:, status: "signed", from_address: key.address, to_address: to,
                          nonce:, tx_hash: signed.hash, raw_tx: signed.raw, items_count:)
      end
      broadcast!(tx)
      tx
    end
  end

  test "bypassing the advisory lock: the UNIQUE (chain, from, nonce) index refuses the second signature" do
    gate = Queue.new
    results = 4.times.map do
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          gate.pop
          UnlockedSubmitter.new(key: @key).submit!(kind: "test", to: "0x" + "33" * 20, data: "".b, gas: 30_000)
          :ok
        rescue ActiveRecord::RecordNotUnique
          :refused
        end
      end
    end
    4.times { gate << :go }
    outcome = results.map(&:value)
    assert_includes outcome, :refused, "racing unlocked signers collide (#{outcome.tally})"
    assert_equal 0, Chain::Tx.group(:chain_id, :from_address, :nonce).having("count(*) > 1").count.size, "never two stored txs for one nonce"
    assert_equal Chain::Tx.where(from_address: @key.address).count, Chain::Tx.where(from_address: @key.address).distinct.count(:nonce)
  end
end
