# W8 chain red team - non-disruptive attacks on QasidChain from a rogue box that sits on the
# validators' P2P network AND on the RPC network (worst case: a compromised RPC client such as
# a popped web container). No operator key, no vault, no DB. Disruptive drills (crash, partition,
# rogue peer, clock skew, key rotation, disk tamper, load) live in redteam/chain/*.sh.
#   bin/redteam chain
require_relative "../lib/rt_chain"
E = RT::Eth
s = RT::Suite.new("chain")
pre = E.pre
anchor_addr = pre.dig("contracts", "LedgerAnchor")
settle_addr = pre.dig("contracts", "InstantSettlement")
operator = pre["operator"]
attacker = E.fresh_key
s.note("attacker key #{attacker.address} (fresh, never allowlisted); operator #{operator}; contracts #{pre['contracts']}")

def healthy_all
  E::NODES.map { |u| r = E.rpc(u, "eth_blockNumber"); r["result"]&.to_i(16) }
end

head0 = healthy_all

# ------------------------------------------------------------------ RPC surface (#10)
s.attack("ch-rpc-01", category: "rpc exposure", technique: "rpc_modules on all 4 validators: which JSON-RPC APIs are enabled",
         expected: "no ADMIN/DEBUG/MINER/TRACE/PLUGINS; PERM only behind authentication") do |ev|
  mods = E::NODES.to_h { |u| ["chain-node-#{E::NODES.index(u) + 1}", E.rpc(u, "rpc_modules")["result"]&.keys || E.err(E.rpc(u, "rpc_modules"))] }
  ev[:modules] = mods
  mods.values.all? { |m| m.is_a?(Array) && (m.map(&:downcase) & %w[admin debug miner trace plugins]).empty? }
end

s.attack("ch-rpc-02", category: "rpc privilege", technique: "unauthenticated qbft_proposeValidatorVote(attacker, true) on every validator (3 votes add a validator)",
         expected: "refused (authentication required) - otherwise any RPC client can vote a rogue validator in",
         fix: "rpc-http-authentication on every node; only read methods + eth_sendRawTransaction in --rpc-http-api-methods-no-auth (chain/scripts/node.sh, rpc-auth.toml from chain-init)") do |ev|
  res = E::NODES.map { |u| E.rpc(u, "qbft_proposeValidatorVote", attacker.address, true) }
  ev[:answers] = res.map { |r| r["result"].nil? ? E.err(r) : "ACCEPTED #{r['result']}" }
  accepted = res.each_index.select { |i| res[i]["result"] }
  # clean up immediately if the attack worked (never leave a pending vote behind)
  ev[:cleanup] = accepted.map { |i| E.err(E.rpc(E::NODES[i], "qbft_discardValidatorVote", attacker.address)).then { |x| x } } if accepted.any?
  accepted.empty?
end

dangerous = [["perm_addAccountsToAllowlist", [[attacker.address]]], ["perm_reloadPermissionsFromFile", []],
             ["perm_addNodesToAllowlist", [["enode://" + "ab" * 64 + "@10.77.0.66:30303"]]],
             ["admin_addPeer", ["enode://" + "ab" * 64 + "@10.77.0.66:30303"]], ["admin_changeLogLevel", ["TRACE"]],
             ["debug_setHead", ["0x1"]], ["debug_resyncWorldstate", []], ["miner_stop", []],
             ["qbft_discardValidatorVote", [operator || "0x" + "00" * 20]], ["qbft_getPendingVotes", []],
             ["txpool_besuTransactions", []], ["eth_sendTransaction", [{ from: operator, to: anchor_addr, data: "0x" }]]]
s.attack("ch-rpc-03", category: "rpc privilege", technique: "unauthenticated admin/debug/perm/miner/qbft-write/txpool-dump calls on every validator (#{dangerous.size} methods)",
         expected: "every call refused (not enabled or 401 unauthorized)") do |ev|
  bad = []
  ev[:answers] = dangerous.to_h do |m, p|
    ans = E::NODES.map { |u| r = E.rpc(u, m, *p); r.key?("result") ? "OK" : E.err(r) }
    bad << m if ans.include?("OK")
    [m, ans.uniq]
  end
  ev[:accepted] = bad
  bad.empty?
end

s.attack("ch-rpc-04", category: "rpc dos", technique: "JSON-RPC batch of 5000 calls and a 12 MB body to chain-node-1",
         expected: "refused by --rpc-http-max-batch-size (1024) / max content length; node stays healthy") do |ev|
  big = 5000.times.map { |i| { jsonrpc: "2.0", id: i, method: "eth_blockNumber", params: [] } }
  r1 = E.rpc(E::NODES[0], payload: big, timeout: 15)
  ev[:batch5000] = r1["batch"] ? "answered #{r1['batch'].size} items" : E.err(r1)
  r2 = E.rpc(E::NODES[0], raw: JSON.generate({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ data: "0x" + "ab" * 6_000_000 }, "latest"] }), timeout: 20)
  ev[:body12mb] = r2.key?("result") ? "answered" : E.err(r2)
  ev[:after] = healthy_all
  r1["batch"].to_a.size < 5000 && !r2.key?("result") && ev[:after].all?
end

s.attack("ch-rpc-05", category: "rpc dos", technique: "connection exhaustion: hold 90 idle keep-alive sockets on chain-node-1's RPC (Besu limit 80 active connections)",
         expected: "bounded: only that node's RPC refuses new clients while held; the other 3 serve; node-1 recovers when released (only chain_rpc members can even try)") do |ev|
  held = []
  90.times do
    sk = Socket.tcp("10.78.0.11", 8545, connect_timeout: 2)
    sk.write("POST / HTTP/1.1\r\nHost: chain-node-1\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{")
    held << sk
  rescue => e
    (ev[:connect_errors] ||= Hash.new(0))[e.class.name.split("::").last] += 1
  end
  sleep 1
  ev[:held] = held.size
  ev[:node1_while_held] = E.err(E.rpc(E::NODES[0], "eth_blockNumber", timeout: 3)).then { |x| x == "HTTP 200" ? "answered" : x }
  ev[:others_while_held] = E::NODES[1..].map { |u| E.rpc(u, "eth_blockNumber", timeout: 3)["result"] ? "answered" : "refused" }
  held.each { |sk| sk.close rescue nil }
  sleep 2
  ev[:node1_after_release] = E.rpc(E::NODES[0], "eth_blockNumber", timeout: 3)["result"] ? "answered" : "refused"
  ev[:others_while_held].all?("answered") && ev[:node1_after_release] == "answered"
end

# ------------------------------------------------------------------ stolen network position, no key (#5)
s.attack("ch-key-01", category: "key compromise", technique: "fresh secp256k1 key signs LedgerAnchor.anchor(next height, forged hash) and broadcasts to every validator",
         expected: "account permissioning refuses the tx at the node (never enters a block)") do |ev|
  latest = E.rpc(E::NODES[0], "eth_call", { to: anchor_addr, data: E.data("LedgerAnchor", :latestHeight, 0) }, "latest")["result"].to_s.to_i(16)
  data = E.data("LedgerAnchor", :anchor, 0, latest + 1, "0x" + "66" * 32, "0x" + "00" * 32, "0x" + "77" * 32, 1, Time.now.to_i)
  tx = E.raw_tx(attacker, chain_id: E::LIVE_CHAIN, nonce: 0, to: anchor_addr, data:)
  ans = E::NODES.map { |u| E.rpc(u, "eth_sendRawTransaction", tx.raw) }
  ev[:answers] = ans.map { |r| r["result"] ? "ACCEPTED #{r['result']}" : E.err(r) }.uniq
  sleep 2
  ev[:receipt] = E.rpc(E::NODES[1], "eth_getTransactionReceipt", tx.hash)["result"]
  ans.none? { |r| r["result"] } && ev[:receipt].nil?
end

s.attack("ch-key-02", category: "key compromise", technique: "fresh key broadcasts InstantSettlement.recordBatch with a forged Rs 1,000,000 receipt",
         expected: "refused by the account allowlist") do |ev|
  leg = { "ref" => "0x" + "aa" * 32, "merchant" => "0x" + "bb" * 32, "amountMinor" => 100_000_000, "mode" => 1, "kind" => 0,
          "entryHash" => "0x" + "cc" * 32, "ledgerTime" => (Time.now.to_f * 1000).to_i }
  tx = E.raw_tx(attacker, chain_id: E::LIVE_CHAIN, nonce: 0, to: settle_addr, data: E.data("InstantSettlement", :recordBatch, [leg]), gas: 1_000_000)
  ans = E::NODES.map { |u| E.rpc(u, "eth_sendRawTransaction", tx.raw) }
  ev[:answers] = ans.map { |r| r["result"] ? "ACCEPTED" : E.err(r) }.uniq
  ans.none? { |r| r["result"] }
end

s.attack("ch-key-03", category: "access control", technique: "simulate (eth_call from attacker) every state-changing contract function: anchor, record, recordBatch, grant/revokeOperator, transferOwnership, acceptOwnership",
         expected: "every call reverts with NotOperator / NotOwner (defence in depth behind the allowlist)") do |ev|
  leg = { "ref" => "0x" + "aa" * 32, "merchant" => "0x" + "bb" * 32, "amountMinor" => 1, "mode" => 0, "kind" => 0, "entryHash" => "0x" + "cc" * 32, "ledgerTime" => 1 }
  calls = {
    "anchor" => [anchor_addr, E.data("LedgerAnchor", :anchor, 0, 999_999, "0x" + "66" * 32, E::ZERO32, E::ZERO32, 1, 1)],
    "record" => [settle_addr, E.data("InstantSettlement", :record, leg)],
    "recordBatch" => [settle_addr, E.data("InstantSettlement", :recordBatch, [leg])],
    "grantOperator(anchor)" => [anchor_addr, E.data("LedgerAnchor", :grantOperator, attacker.address)],
    "grantOperator(settle)" => [settle_addr, E.data("InstantSettlement", :grantOperator, attacker.address)],
    "revokeOperator" => [settle_addr, E.data("InstantSettlement", :revokeOperator, operator)],
    "transferOwnership" => [anchor_addr, E.data("LedgerAnchor", :transferOwnership, attacker.address)],
    "acceptOwnership" => [anchor_addr, E.data("LedgerAnchor", :acceptOwnership)]
  }
  ev[:reverts] = calls.transform_values do |(to, data)|
    r = E.rpc(E::NODES[0], "eth_call", { from: attacker.address, to:, data:, gas: "0x7a120" }, "latest")
    r["result"] ? "SUCCEEDED" : (E.decode_error(r.dig("error", "data")) || E.err(r))
  end
  ev[:reverts].values.all? { |v| %w[NotOperator NotOwner].include?(v) }
end

# ------------------------------------------------------------------ replay (#6)
s.attack("ch-rep-01", category: "replay", technique: "re-broadcast an old, already-mined operator tx (exact signed bytes) to all 4 validators",
         expected: "nonce too low / already known; no second write (recordCount + latestHeight unchanged)") do |ev|
  old = pre["old_tx"] or next :skip
  before = [E.rpc(E::NODES[0], "eth_call", { to: settle_addr, data: E.data("InstantSettlement", :recordCount) }, "latest")["result"]]
  ans = E::NODES.map { |u| E.rpc(u, "eth_sendRawTransaction", old["raw"]) }
  ev[:answers] = ans.map { |r| r["result"] ? "accepted (#{r['result'] == old['hash'] ? 'same hash, already mined' : 'NEW'})" : E.err(r) }.uniq
  r = E.rpc(E::NODES[0], "eth_getTransactionReceipt", old["hash"])["result"]
  ev[:original_block] = r && r["blockNumber"].to_i(16)
  ev[:mined_once] = r && r["transactionHash"] == old["hash"]
  ans.none? { |x| x["result"] && x["result"] != old["hash"] } && ev[:mined_once]
end

s.attack("ch-rep-02", category: "replay", technique: "cross-chain: replay a live (chainId 7337) operator tx on chain-dev (7338)",
         expected: "rejected: EIP-155 chain id in the signature does not match") do |ev|
  old = pre["old_tx"] or next :skip
  v = E.legacy_v(old["raw"])
  ev[:v] = v
  ev[:eip155] = [35 + 2 * E::LIVE_CHAIN, 36 + 2 * E::LIVE_CHAIN].include?(v)
  r = E.rpc(E::DEV, "eth_sendRawTransaction", old["raw"])
  ev[:dev_answer] = r["result"] ? "ACCEPTED" : E.err(r)
  ev[:eip155] && !r["result"]
end

s.attack("ch-rep-03", category: "replay", technique: "cross-chain the other way: tx signed for chain-dev (7338) sent to the live validators",
         expected: "rejected (wrong chain id / sender not allowlisted)") do |ev|
  tx = E.raw_tx(attacker, chain_id: E::DEV_CHAIN, nonce: 0, to: anchor_addr, data: "0x")
  ans = E::NODES.map { |u| E.rpc(u, "eth_sendRawTransaction", tx.raw) }
  ev[:answers] = ans.map { |r| r["result"] ? "ACCEPTED" : E.err(r) }.uniq
  ans.none? { |r| r["result"] }
end

s.attack("ch-rep-04", category: "replay", technique: "pre-EIP-155 (unprotected, v=27/28) tx - valid on ANY chain - sent to chain-dev (no account allowlist) and to the validators",
         expected: "refused by --strict-tx-replay-protection-enabled on every node",
         fix: "--strict-tx-replay-protection-enabled=true in chain/scripts/node.sh and dev.sh (Besu default is false)") do |ev|
  k = E.fresh_key
  raw, _hash = E.unprotected_tx(k, nonce: 0, to: "0x" + "11" * 20)
  d = E.rpc(E::DEV, "eth_sendRawTransaction", raw)
  l = E.rpc(E::NODES[0], "eth_sendRawTransaction", raw)
  ev[:dev] = d["result"] ? "ACCEPTED #{d['result']}" : E.err(d)
  ev[:live] = l["result"] ? "ACCEPTED" : E.err(l)
  !d["result"] && !l["result"]
end

# ------------------------------------------------------------------ P2P garbage (#2)
s.attack("ch-p2p-01", category: "p2p fuzz", technique: "40 TCP connections per validator to devp2p 30303: random bytes, a fake 307-byte RLPx auth, an oversized frame, and idle slowloris sockets",
         expected: "connections dropped, validators keep their 3 peers and keep finalizing") do |ev|
  socks = []
  errs = Hash.new(0)
  E::NODE_IPS.each do |ip|
    40.times do |i|
      sk = Socket.tcp(ip, 30303, connect_timeout: 2)
      payload = case i % 4
                when 0 then SecureRandom.random_bytes(1024)
                when 1 then [307].pack("n") + SecureRandom.random_bytes(307)
                when 2 then [0xffff].pack("n") + SecureRandom.random_bytes(65_535)
                else "".b
                end
      sk.write(payload) unless payload.empty?
      socks << sk
    rescue => e
      errs[e.class.name.split("::").last] += 1
    end
  end
  sleep 3
  closed = socks.count do |sk|
    sk.read_nonblock(1)
    false
  rescue IO::WaitReadable
    false
  rescue EOFError, Errno::ECONNRESET, Errno::EPIPE
    true
  end
  socks.each { |sk| sk.close rescue nil }
  ev[:opened] = socks.size; ev[:connect_errors] = errs; ev[:closed_by_node] = closed
  sleep 2
  ev[:peers] = E::NODES.map { |u| E.result(u, "net_peerCount")&.to_i(16) }
  ev[:heads_before] = head0; ev[:heads_after] = healthy_all
  ev[:peers].all? { |p| p == 3 } && ev[:heads_after].compact.size == 4 && ev[:heads_after].min > head0.compact.min
end

s.attack("ch-p2p-02", category: "p2p fuzz", technique: "UDP junk at the discovery port 30303 of every validator",
         expected: "nothing listens (discovery disabled); chain unaffected") do |ev|
  u = UDPSocket.new
  E::NODE_IPS.each { |ip| 20.times { u.send(SecureRandom.random_bytes(200), 0, ip, 30303) rescue nil } }
  u.close
  sleep 1
  ev[:heads] = healthy_all
  ev[:heads].compact.size == 4
end

s.attack("ch-p2p-03", category: "network position", technique: "JSON-RPC reached over the P2P network address (10.77.0.1N:8545)",
         expected: "closed: RPC listens only on the dedicated chain-rpc network",
         fix: "RPC bound to the chain_rpc network IP (10.78.0.1N); validators left the shared internal network (chain/compose.yaml, node.sh)") do |ev|
  ev[:tcp] = E::NODE_IPS.map { |ip| E.tcp_open?(ip, 8545) }
  ev[:tcp].none?("open")
end

# ------------------------------------------------------------------ finality (#8)
s.attack("ch-fin-01", category: "finality", technique: "compare block hashes of the last 400 heights on all 4 validators",
         expected: "identical hash at every height on every node (QBFT: no forks, no reorgs)") do |ev|
  top = healthy_all.compact.min
  from = [top - 400, 0].max
  maps = E::NODES.map { |u| E.block_hashes(u, from, top) }
  conflicts = (from..top).count { |h| maps.map { |m| m[h] }.compact.uniq.size > 1 }
  ev[:range] = [from, top]; ev[:heights_compared] = top - from + 1; ev[:conflicts] = conflicts
  ev[:missing] = maps.map { |m| (top - from + 1) - m.size }
  conflicts.zero? && ev[:missing].all?(&:zero?)
end

s.attack("ch-fin-02", category: "finality", technique: "validator set at the head on every node vs the 4 allowlisted validators",
         expected: "exactly the 4 known validators everywhere (no rogue validator voted in)") do |ev|
  known = pre["nodes"].to_a.map { |n| n["address"].downcase }.sort
  sets = E::NODES.map { |u| E.result(u, "qbft_getValidatorsByBlockNumber", "latest")&.map(&:downcase)&.sort }
  ev[:sets_equal_known] = sets.map { |x| x == known }
  known.size == 4 && sets.all? { |x| x == known }
end

exit(s.finish!(chain: { chain_id: pre["chain_id"], operator:, contracts: pre["contracts"] }) > 0 ? 1 : 0)
