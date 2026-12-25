# rt-service: redteam
# W8 chain exposure - from the PLAIN attacker box (internal + edge networks, i.e. any popped
# app-side container that is not an RPC client, or anything that got onto the edge network):
# the validators' JSON-RPC and P2P ports must not be reachable at all.
#   bin/redteam chain_exposure
require_relative "../lib/rt_chain"
E = RT::Eth
s = RT::Suite.new("chain_exposure")
targets = (1..4).flat_map { |n| [["chain-node-#{n}", 8545], ["chain-node-#{n}", 30303], ["10.78.0.1#{n}", 8545], ["10.77.0.1#{n}", 30303]] }
s.attack("chx-01", category: "rpc exposure", technique: "TCP connect to every validator's RPC (8545) and P2P (30303) by name and by IP from internal+edge",
         expected: "no route / name does not resolve: the validators are only on the chain + chain_rpc networks",
         fix: "validators left the shared internal network; RPC has its own chain_rpc network (chain/compose.yaml)") do |ev|
  ev[:tcp] = targets.to_h { |h, p| ["#{h}:#{p}", E.tcp_open?(h, p, timeout: 2)] }
  ev[:tcp].values.none?("open")
end
s.attack("chx-02", category: "rpc exposure", technique: "JSON-RPC eth_blockNumber to http://chain-node-1..4:8545 from the plain box",
         expected: "no answer") do |ev|
  ev[:answers] = (1..4).map { |n| E.err(E.rpc("http://chain-node-#{n}:8545", "eth_blockNumber", timeout: 2)) }
  ev[:answers].none? { |a| a.start_with?("HTTP") }
end
s.attack("chx-03", category: "rpc exposure", technique: "the explorer over the edge (https://caddy:8443/chain) is the only public window",
         expected: "200 from the explorer page, and no RPC proxying (POST JSON-RPC to /chain is not forwarded to a node)") do |ev|
  c = RT::Client.new(base: RT::EDGE)
  ev[:explorer] = c.get("/chain").code
  r = c.request(:post, "/chain", raw_body: '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}', headers: { "Content-Type" => "application/json" })
  ev[:post_jsonrpc] = r.code
  ev[:post_body_has_result] = r.body.include?('"result"')
  ev[:explorer] == "200" && !ev[:post_body_has_result]
end
exit(s.finish! > 0 ? 1 : 0)
