# Helpers for tests that talk to the single-node dev chain (service chain-dev).
# Every test run deploys its OWN contract instances, so runs never interfere.
module ChainTestHelper
  def self.require_chain!
    Chain.rpc.call("eth_chainId").to_i(16) == Chain.chain_id or raise "chain-dev answers with the wrong chain id"
  rescue Chain::Unreachable => e
    raise "QasidChain dev node unreachable (start it: docker compose up -d chain-dev): #{e.message}"
  end

  def submitter(key = Chain.signer) = Chain::Submitter.new(key:)

  def wait_receipt(hash, timeout: 20)
    (timeout * 10).times do
      r = Chain.rpc.call("eth_getTransactionReceipt", hash) and return r
      sleep 0.1
    end
    flunk "tx #{hash} not mined within #{timeout}s"
  end

  def deploy_fresh(name, key: Chain.signer)
    c = Chain::Contract.new(name)
    tx = submitter(key).submit!(kind: "deploy", to: nil, data: c.bytecode, gas: Chain::Submitter::DEPLOY_GAS)
    r = wait_receipt(tx.tx_hash)
    assert_equal "0x1", r["status"], "deploy #{name} failed"
    Chain::Contract.new(name, r["contractAddress"])
  end

  # Sends a contract call from `key` and waits for its receipt.
  def transact(contract, fn, *args, key: Chain.signer, gas: 1_500_000)
    tx = submitter(key).submit!(kind: "test", to: contract.address, data: contract.call_data(fn, *args), gas:)
    wait_receipt(tx.tx_hash)
  end

  def revert_reason(contract, receipt) = contract.decode_error(receipt["revertReason"])
  def events(contract, receipt) = receipt["logs"].filter_map { |l| contract.decode_log(l) }

  def bytes32(seed) = "0x" + Chain.sha256_hex(seed.to_s)
end
