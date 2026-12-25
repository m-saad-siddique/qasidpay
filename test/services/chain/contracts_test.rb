require "test_helper"
require_relative "../../support/chain_test_helper"

# Solidity contract tests against a real Besu QBFT node (chain-dev): what the
# contracts must refuse matters more than what they accept.
class Chain::ContractsTest < ActiveSupport::TestCase
  include ChainTestHelper
  ZERO = "0x" + "00" * 32
  STRANGER = Chain::Key.new(Chain.sha256_hex("not-the-operator"))

  setup { ChainTestHelper.require_chain! }

  test "LedgerAnchor: contiguous heights, prev-hash links, no duplicates, operator only" do
    c = deploy_fresh("LedgerAnchor")
    h1, h2 = bytes32("b1"), bytes32("b2")

    r = transact(c, :anchor, 1, 1, h1, ZERO, bytes32("root1"), 4, 1_766_000_000)
    assert_equal "0x1", r["status"]
    ev = events(c, r).find { |e| e[:event] == "BlockAnchored" }
    assert_equal({ "mode" => 1, "height" => 1, "blockHash" => h1 }, ev[:args].slice("mode", "height", "blockHash"))

    dup = transact(c, :anchor, 1, 1, h1, ZERO, bytes32("root1"), 4, 1_766_000_000)
    assert_equal "0x0", dup["status"]
    assert_match "HeightOutOfOrder", revert_reason(c, dup)

    gap = transact(c, :anchor, 1, 3, bytes32("b3"), h2, bytes32("root3"), 1, 1_766_000_010)
    assert_match "HeightOutOfOrder(mode: 1, expected: 2, got: 3)", revert_reason(c, gap)

    badlink = transact(c, :anchor, 1, 2, h2, bytes32("forged"), bytes32("root2"), 1, 1_766_000_005)
    assert_match "PrevHashMismatch", revert_reason(c, badlink)

    stranger = transact(c, :anchor, 1, 2, h2, h1, bytes32("root2"), 1, 1_766_000_005, key: STRANGER)
    assert_match "NotOperator", revert_reason(c, stranger)

    assert_equal "0x1", transact(c, :anchor, 1, 2, h2, h1, bytes32("root2"), 1, 1_766_000_005)["status"]
    assert_equal "0x1", transact(c, :anchor, 0, 1, h1, ZERO, bytes32("root1"), 4, 1_766_000_000)["status"], "modes are separate chains"
    assert_equal 2, c.read(:latestHeight, 1)
    assert c.read(:isAnchored, 1, 2, h2)
    refute c.read(:isAnchored, 1, 2, h1)
    assert_equal h2, c.read(:getAnchor, 1, 2)["blockHash"]
    assert_equal 3, c.read(:totalAnchors)
  end

  test "InstantSettlement: batch records, idempotent re-send, forged duplicate refused, roles" do
    c = deploy_fresh("InstantSettlement")
    m = bytes32("merchant:mch_1")
    leg = ->(ref, amount, kind = 0) { { "ref" => bytes32(ref), "merchant" => m, "amountMinor" => amount, "mode" => 1, "kind" => kind,
                                        "entryHash" => bytes32("entry:#{ref}"), "ledgerTime" => 1_766_000_000_000 } }

    r = transact(c, :recordBatch, [leg.("settle:pi_1", 975_00), leg.("settle:pi_2", 487_50)])
    assert_equal "0x1", r["status"]
    assert_equal 2, events(c, r).count { |e| e[:event] == "SettlementRecorded" }
    assert_equal 1_462_50, c.read(:settledTotal, m, 1)

    again = transact(c, :recordBatch, [leg.("settle:pi_1", 975_00), leg.("settle:pi_3", 100_00)])
    assert_equal "0x1", again["status"], "identical re-send is a no-op, not an error"
    assert_equal %w[SettlementDuplicate SettlementRecorded], events(c, again).map { |e| e[:event] }
    assert_equal 1_562_50, c.read(:settledTotal, m, 1), "no double counting"

    forged = transact(c, :record, leg.("settle:pi_1", 9_999_00))
    assert_match "ConflictingRecord", revert_reason(c, forged)

    assert_match "ZeroAmount", revert_reason(c, transact(c, :record, leg.("settle:pi_z", 0)))
    assert_match "BadKind", revert_reason(c, transact(c, :record, leg.("settle:pi_k", 1, 7)))

    assert_equal "0x1", transact(c, :record, leg.("refund:re_1", 200_00, 1))["status"]
    assert_equal 200_00, c.read(:refundedTotal, m, 1)
    rec = c.read(:getRecord, bytes32("refund:re_1"))
    assert_equal [200_00, 1, 1], [rec["amountMinor"], rec["kind"], rec["mode"]]
    assert_equal 4, c.read(:recordCount)

    assert_match "NotOperator", revert_reason(c, transact(c, :record, leg.("settle:pi_x", 1), key: STRANGER))
    assert_match "NotOwner", revert_reason(c, transact(c, :grantOperator, STRANGER.address, key: STRANGER))
    assert_equal "0x1", transact(c, :grantOperator, STRANGER.address)["status"]
    assert_equal "0x1", transact(c, :record, leg.("settle:pi_x", 1), key: STRANGER)["status"]
    transact(c, :revokeOperator, STRANGER.address)
    assert_match "NotOperator", revert_reason(c, transact(c, :record, leg.("settle:pi_y", 1), key: STRANGER))
  end
end
