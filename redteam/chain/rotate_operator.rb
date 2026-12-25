# Operator key rotation - the on-chain half (runs in a one-off chain-relayer container, which is
# the only image that may hold a signer key). See redteam/chain/rotate-operator.sh.
#   STEP=grant  (signed by the OLD key)  grantOperator(NEW) + transferOwnership(NEW) on both contracts
#   STEP=accept (signed by the NEW key)  acceptOwnership() + revokeOperator(OLD) on both contracts
#   STEP=probe  (signed by the OLD key, after it left the allowlist) - must be refused everywhere
#   STEP=status                          owner / operator flags only
key = Chain.signer
sub = Chain::Submitter.new(key:)
cs = Chain::Contract::NAMES.map { |n| Chain::Contract.deployed(n) }
new_op = ENV["NEW_OPERATOR"].to_s.downcase
old_op = ENV["OLD_OPERATOR"].to_s.downcase
results = []
send_tx = lambda do |c, fn, *args|
  tx = sub.submit!(kind: "admin", to: c.address, data: c.call_data(fn, *args), gas: 200_000)
  r = nil
  300.times { (r = Chain.rpc.call("eth_getTransactionReceipt", tx.tx_hash)) ? break : sleep(0.1) }
  raise "#{fn} not mined" unless r
  sub.finalize!(tx, r)
  results << { contract: c.name, fn:, args:, status: r["status"], block: r["blockNumber"].to_i(16), reason: tx.reload.revert_reason }
  raise "#{c.name}.#{fn} reverted: #{tx.revert_reason}" unless r["status"] == "0x1"
end
case ENV.fetch("STEP")
when "grant"
  cs.each { |c| send_tx.(c, :grantOperator, new_op); send_tx.(c, :transferOwnership, new_op) }
when "accept"
  cs.each { |c| send_tx.(c, :acceptOwnership); send_tx.(c, :revokeOperator, old_op) }
when "probe"
  a = cs.find { |c| c.name == "LedgerAnchor" }
  latest = a.read(:latestHeight, 0)
  data = a.call_data(:anchor, 0, latest + 1, "0x" + "66" * 32, "0x" + "00" * 32, "0x" + "00" * 32, 1, Time.now.to_i)
  nonce = Chain.rpc.call("eth_getTransactionCount", key.address, "pending").to_i(16)
  signed = Chain::Transaction.sign(key:, chain_id: Chain.chain_id, nonce:, to: a.address, data:, gas: 300_000)
  send = begin
    Chain.rpc.call("eth_sendRawTransaction", signed.raw)
    "ACCEPTED"
  rescue Chain::RpcError => e
    e.message
  end
  sim = begin
    Chain.rpc.call("eth_call", { from: key.address, to: a.address, data: Chain::Abi.bin_to_hex(data) }, "latest")
    "SUCCEEDED"
  rescue Chain::RpcError => e
    a.decode_error(e.data) || e.message
  end
  results << { probe: "old key after rotation", address: key.address, send_raw: send, eth_call: sim }
end
status = cs.to_h do |c|
  [c.name, { owner: c.read(:owner), pending_owner: c.read(:pendingOwner),
             old_is_operator: old_op.present? && c.read(:isOperator, old_op), new_is_operator: new_op.present? && c.read(:isOperator, new_op) }]
end
puts JSON.generate(step: ENV["STEP"], signer: key.address, results:, contracts: status)
