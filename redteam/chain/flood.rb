# Zero-gas tx flood from the redteam-chain box (no gas price = no economic spam protection).
#   FLOOD_KEY=<hex|fresh> FLOOD_N=20000 [FLOOD_TO=0x..] [FLOOD_DATA=0x..] ruby chain/flood.rb <name>
# fresh = a NEW key per tx (models many disallowed accounts); a hex key = one (allowlisted) account
# with sequential nonces. Signed txs are pushed in JSON-RPC batches of 200, round-robin over the
# 4 validators. Prints accepted/refused counts, send rate and the pool size afterwards.
require_relative "../lib/rt_chain"
E = RT::Eth
name = ARGV[0] || "flood"
n = Integer(ENV.fetch("FLOOD_N", "5000"))
fresh = ENV.fetch("FLOOD_KEY", "fresh") == "fresh"
key = fresh ? nil : Chain::Key.new(ENV["FLOOD_KEY"])
to = ENV.fetch("FLOOD_TO", "0x" + "44" * 20)
data = Chain::Abi.hex_to_bin(ENV.fetch("FLOOD_DATA", "0x"))
nonce0 = key ? E.rpc(E::NODES[0], "eth_getTransactionCount", key.address, "pending")["result"].to_i(16) : 0
t0 = Time.now
signed = n.times.map do |i|
  k = key || E.fresh_key
  Chain::Transaction.sign(key: k, chain_id: E::LIVE_CHAIN, nonce: key ? nonce0 + i : 0, to:, data:, gas: 60_000).raw
end
sign_s = (Time.now - t0).round(1)
t1 = Time.now
tally = Hash.new(0)
signed.each_slice(200).with_index do |sl, j|
  url = E::NODES[j % 4]
  res = E.rpc(url, payload: sl.each_with_index.map { |raw, i| { jsonrpc: "2.0", id: i, method: "eth_sendRawTransaction", params: [raw] } }, timeout: 30)
  Array(res["batch"]).each { |r| tally[r["result"] ? "accepted" : r.dig("error", "message").to_s[0, 60]] += 1 }
  tally[E.err(res)] += sl.size unless res["batch"]
end
send_s = (Time.now - t1).round(1)
pool = E::NODES.map { |u| E.rpc(u, "txpool_besuStatistics")["result"] }
puts JSON.generate(name:, txs: n, distinct_senders: fresh ? n : 1, sign_s:, send_s:, send_rate_per_s: (n / [send_s, 0.1].max).round,
                   answers: tally, txpool_after: pool.map { |p| p && p.transform_values { |v| v.is_a?(String) && v.start_with?("0x") ? v.to_i(16) : v } })
