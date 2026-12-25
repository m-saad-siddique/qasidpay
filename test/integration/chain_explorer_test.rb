require "test_helper"
require_relative "../support/chain_test_helper"

# The QasidChain explorer in the real request cycle (dev chain behind it).
class ChainExplorerTest < ActionDispatch::IntegrationTest
  include ChainTestHelper

  setup do
    ChainTestHelper.require_chain!
    @contracts = Chain::Deployer.ensure!
    @anchor = Chain::Contract.deployed("LedgerAnchor")
  end

  def sign_in(u) = post(session_path, params: { email_address: u.email_address, password: "correct horse battery" })

  def anchored_block!
    fund(user, 1_000_00)
    b = Ledger.seal!(mode: "live")
    prev = b.height == 1 ? "0x#{'0' * 64}" : "0x#{b.prev_hash}"
    latest = @anchor.read(:latestHeight, 1)
    skip_ok = latest >= b.height
    transact(@anchor, :anchor, 1, b.height, "0x#{b.block_hash}", prev, "0x#{b.merkle_root}", b.entries_count, b.sealed_at.to_i) unless skip_ok
    b
  end

  test "public explorer: page, live turbo-stream feed, block + tx detail, CSP-safe markup" do
    head = Chain.rpc.call("eth_blockNumber").to_i(16)
    Chain::Block.create!(chain_id: Chain.chain_id, number: head, block_hash: "0x#{'ab' * 32}", parent_hash: "0x#{'cd' * 32}",
                         tx_count: 1, minted_at: Time.current, observed_at: Time.current)
    get chain_path
    assert_response :success
    assert_select "h2.cx-title", "QasidChain"
    assert_select "#chain-blocks a.cb", minimum: 1
    assert_select "#chain-validators"
    assert_select "[data-controller~='chain-poll']"
    assert_select "[style]", 0, "no inline styles (strict CSP)"
    assert_select "script:not([src]):not([type='importmap']):not([type='module'])", 0

    get chain_live_path(after: head - 1, tx_after: 0), headers: { "Accept" => "text/vnd.turbo-stream.html" }
    assert_response :success
    assert_equal "text/vnd.turbo-stream.html", response.media_type
    assert_includes response.body, %(target="chain-blocks")
    assert_includes response.body, %(target="chain-cursor")

    deploy_tx = Chain::DeployedContract.find_by!(name: "LedgerAnchor").tx_hash
    get chain_tx_path(deploy_tx)
    assert_response :success
    get chain_block_path(1)
    assert_response :success
    assert_select ".cx-dl"
  end

  test "verify button recomputes the ledger block and compares it with the chain" do
    b = anchored_block!
    get chain_verify_path("live", b.height)
    assert_response :success
    assert_select "turbo-frame#verify-live-#{b.height} .cx-verify.ok"
  end

  test "settlement amounts are hidden from the public, shown to ops; ops page needs ops" do
    leg = { "ref" => bytes32("x"), "merchant" => bytes32("m"), "amountMinor" => 123_45, "mode" => 1, "kind" => 0,
            "entryHash" => bytes32("e"), "ledgerTime" => 1 }
    s = Chain::Contract.deployed("InstantSettlement")
    tx = submitter.submit!(kind: "settlement", to: s.address, data: s.call_data(:recordBatch, [leg]), gas: 400_000)
    wait_receipt(tx.tx_hash)
    get chain_tx_path(tx.tx_hash)
    assert_response :success
    assert_includes response.body, "hidden"
    refute_includes response.body, "Rs 123.45"

    customer = user
    sign_in(customer)
    get ops_chain_path
    assert_redirected_to wallet_path

    ops = user("Ops").tap { |u| u.update!(role: "ops") }
    delete session_path
    sign_in(ops)
    get chain_tx_path(tx.tx_hash)
    assert_includes response.body, "Rs 123.45"
    get ops_chain_path
    assert_response :success
    assert_select "turbo-cable-stream-source[channel='Turbo::StreamsChannel']"
    post ops_chain_audit_path, params: { mode: "live" }
    assert_redirected_to ops_chain_path
    follow_redirect!
    assert_select ".cx-verify"
  end
end
