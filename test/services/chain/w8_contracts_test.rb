require "test_helper"
require_relative "../../support/chain_test_helper"

# W8 red team - contract-level attacks (chain-dev, fresh contracts per test):
# access control on EVERY state-changing function, conflicting / duplicate settlements,
# anchor gaps / forks / duplicates / empty hashes, recordBatch edge cases, ownership hijack.
class Chain::W8ContractsTest < ActiveSupport::TestCase
  include ChainTestHelper
  ZERO = "0x" + "00" * 32

  setup do
    ChainTestHelper.require_chain!
    @owner = Chain::Key.new(SecureRandom.hex(32))
    @mallory = Chain::Key.new(SecureRandom.hex(32))
  end

  def leg(ref, amount: 100_00, merchant: "m1", kind: 0, mode: 1, entry: nil)
    { "ref" => bytes32(ref), "merchant" => bytes32(merchant), "amountMinor" => amount, "mode" => mode, "kind" => kind,
      "entryHash" => bytes32(entry || "entry:#{ref}"), "ledgerTime" => 1_766_000_000_000 }
  end

  def reason(c, r) = revert_reason(c, r).to_s

  test "every state-changing function refuses a non-operator / non-owner" do
    a = deploy_fresh("LedgerAnchor", key: @owner)
    s = deploy_fresh("InstantSettlement", key: @owner)
    calls = {
      [a, :anchor, 0, 1, bytes32("b1"), ZERO, bytes32("r"), 1, 1] => "NotOperator",
      [s, :record, leg("x")] => "NotOperator",
      [s, :recordBatch, [leg("x")]] => "NotOperator",
      [a, :grantOperator, @mallory.address] => "NotOwner",
      [s, :grantOperator, @mallory.address] => "NotOwner",
      [a, :revokeOperator, @owner.address] => "NotOwner",
      [s, :revokeOperator, @owner.address] => "NotOwner",
      [a, :transferOwnership, @mallory.address] => "NotOwner",
      [s, :transferOwnership, @mallory.address] => "NotOwner",
      [a, :acceptOwnership] => "NotOwner",
      [s, :acceptOwnership] => "NotOwner"
    }
    calls.each do |(c, fn, *args), want|
      r = transact(c, fn, *args, key: @mallory)
      assert_equal "0x0", r["status"], "#{c.name}.#{fn} must revert for a stranger"
      assert_match want, reason(c, r), "#{c.name}.#{fn}"
    end
    assert_equal 0, a.read(:totalAnchors)
    assert_equal 0, s.read(:recordCount)
    refute a.read(:isOperator, @mallory.address)
    assert_equal @owner.address, a.read(:owner)
  end

  test "ownership: two-step transfer, only the nominee can accept, zero address refused, operators are not owners" do
    a = deploy_fresh("LedgerAnchor", key: @owner)
    assert_match "ZeroAddress", reason(a, transact(a, :transferOwnership, "0x" + "00" * 20, key: @owner))
    assert_match "ZeroAddress", reason(a, transact(a, :grantOperator, "0x" + "00" * 20, key: @owner))
    op = Chain::Key.new(SecureRandom.hex(32))
    assert_equal "0x1", transact(a, :grantOperator, op.address, key: @owner)["status"]
    assert_match "NotOwner", reason(a, transact(a, :grantOperator, @mallory.address, key: op)), "an operator cannot mint operators"
    assert_match "NotOwner", reason(a, transact(a, :transferOwnership, op.address, key: op))

    heir = Chain::Key.new(SecureRandom.hex(32))
    assert_equal "0x1", transact(a, :transferOwnership, heir.address, key: @owner)["status"]
    assert_equal @owner.address, a.read(:owner), "nothing changes until the nominee accepts"
    assert_match "NotOwner", reason(a, transact(a, :acceptOwnership, key: @mallory)), "a third party cannot accept"
    assert_equal "0x1", transact(a, :acceptOwnership, key: heir)["status"]
    assert_equal heir.address, a.read(:owner)
    assert_equal "0x" + "00" * 20, a.read(:pendingOwner)
    assert_match "NotOwner", reason(a, transact(a, :revokeOperator, op.address, key: @owner)), "the old owner lost its powers"
    assert_match "NotOwner", reason(a, transact(a, :acceptOwnership, key: heir)), "accept is one-shot"
  end

  test "anchors: gaps, forks, duplicates, empty hash, bad mode, genesis link" do
    a = deploy_fresh("LedgerAnchor", key: @owner)
    h1, h2 = bytes32("b1"), bytes32("b2")
    assert_match "HeightOutOfOrder(mode: 0, expected: 1, got: 0)", reason(a, transact(a, :anchor, 0, 0, h1, ZERO, ZERO, 1, 1, key: @owner))
    assert_match "PrevHashMismatch", reason(a, transact(a, :anchor, 0, 1, h1, bytes32("not-zero"), ZERO, 1, 1, key: @owner)), "genesis must link to 0x00"
    assert_match "EmptyHash", reason(a, transact(a, :anchor, 0, 1, ZERO, ZERO, ZERO, 1, 1, key: @owner))
    assert_match "BadMode", reason(a, transact(a, :anchor, 2, 1, h1, ZERO, ZERO, 1, 1, key: @owner))
    assert_equal "0x1", transact(a, :anchor, 0, 1, h1, ZERO, bytes32("r1"), 3, 1, key: @owner)["status"]
    assert_match "HeightOutOfOrder", reason(a, transact(a, :anchor, 0, 1, h1, ZERO, bytes32("r1"), 3, 1, key: @owner)), "identical duplicate"
    assert_match "HeightOutOfOrder", reason(a, transact(a, :anchor, 0, 1, bytes32("other"), ZERO, bytes32("r1"), 3, 1, key: @owner)), "rewrite of a height"
    assert_match "HeightOutOfOrder(mode: 0, expected: 2, got: 5)", reason(a, transact(a, :anchor, 0, 5, h2, h1, ZERO, 1, 1, key: @owner)), "gap"
    assert_match "PrevHashMismatch", reason(a, transact(a, :anchor, 0, 2, h2, bytes32("fork"), ZERO, 1, 1, key: @owner)), "fork"
    assert_equal "0x1", transact(a, :anchor, 0, 2, h2, h1, ZERO, 1, 1, key: @owner)["status"]
    assert_equal [2, 2, h1], [a.read(:latestHeight, 0), a.read(:totalAnchors), a.read(:getAnchor, 0, 1)["blockHash"]]
    refute a.read(:isAnchored, 0, 3, ZERO), "the zero hash is never 'anchored'"
  end

  test "settlements: conflicting duplicates in every field revert; identical re-send is a no-op; in-batch conflict reverts the whole batch" do
    s = deploy_fresh("InstantSettlement", key: @owner)
    base = leg("settle:pi_1")
    assert_equal "0x1", transact(s, :record, base, key: @owner)["status"]
    { "amount" => leg("settle:pi_1", amount: 100_01), "merchant" => leg("settle:pi_1", merchant: "m2"),
      "kind" => leg("settle:pi_1", kind: 1), "mode" => leg("settle:pi_1", mode: 0), "entry" => leg("settle:pi_1", entry: "forged") }.each do |field, l|
      assert_match "ConflictingRecord", reason(s, transact(s, :record, l, key: @owner)), "same ref, different #{field}"
    end
    assert_equal "0x1", transact(s, :record, base.merge("ledgerTime" => 1), key: @owner)["status"], "ledgerTime is metadata, not identity"
    assert_equal 1, s.read(:recordCount)

    # one batch with the same ref twice: identical -> one record + one duplicate event
    r = transact(s, :recordBatch, [leg("settle:pi_2"), leg("settle:pi_2")], key: @owner)
    assert_equal %w[SettlementRecorded SettlementDuplicate], events(s, r).map { |e| e[:event] }
    # same ref twice with different amounts in ONE batch -> the whole batch reverts (nothing half-written)
    r = transact(s, :recordBatch, [leg("settle:pi_3"), leg("settle:pi_4"), leg("settle:pi_3", amount: 1)], key: @owner)
    assert_match "ConflictingRecord", reason(s, r)
    assert_equal 0, s.read(:getRecord, bytes32("settle:pi_4"))["recordedAt"], "atomic: no leg of a reverted batch is kept"
    assert_equal 2, s.read(:recordCount)
    assert_equal 100_00 * 2, s.read(:settledTotal, bytes32("m1"), 1)
    assert_match "BadMode", reason(s, transact(s, :record, leg("settle:pi_5", mode: 2), key: @owner))
  end

  test "recordBatch edge cases: empty batch is a no-op, a large batch is gas-metered, an oversized one fails cleanly" do
    s = deploy_fresh("InstantSettlement", key: @owner)
    r = transact(s, :recordBatch, [], key: @owner)
    assert_equal "0x1", r["status"]
    assert_empty events(s, r)
    assert_equal 0, s.read(:recordCount)

    big = 150.times.map { |i| leg("settle:big_#{i}") }   # the relayer's MAX_LEGS
    r = transact(s, :recordBatch, big, key: @owner, gas: Chain::Submitter.settlement_gas(150))
    assert_equal "0x1", r["status"], "the largest batch the relayer sends fits its gas budget"
    assert_operator r["gasUsed"].to_i(16), :<, Chain::Submitter.settlement_gas(150)
    assert_equal 150, s.read(:recordCount)

    # A batch larger than the gas the sender pays for runs out of gas and reverts as a whole.
    huge = 400.times.map { |i| leg("settle:huge_#{i}") }
    r = transact(s, :recordBatch, huge, key: @owner, gas: 5_000_000)
    assert_equal "0x0", r["status"]
    assert_equal 150, s.read(:recordCount), "nothing of the out-of-gas batch is kept"
  end

  test "revoked operator is locked out immediately; re-granting is explicit" do
    s = deploy_fresh("InstantSettlement", key: @owner)
    op = Chain::Key.new(SecureRandom.hex(32))
    transact(s, :grantOperator, op.address, key: @owner)
    assert_equal "0x1", transact(s, :record, leg("a"), key: op)["status"]
    transact(s, :revokeOperator, op.address, key: @owner)
    assert_match "NotOperator", reason(s, transact(s, :record, leg("b"), key: op))
    transact(s, :revokeOperator, @owner.address, key: @owner)
    assert_match "NotOperator", reason(s, transact(s, :record, leg("c"), key: @owner)), "the owner can drop its own write role"
    assert_equal @owner.address, s.read(:owner), "but keeps ownership (can re-grant)"
    assert_equal "0x1", transact(s, :grantOperator, @owner.address, key: @owner)["status"]
  end
end
