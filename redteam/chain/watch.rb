# W8 reorg watcher (runs in the redteam-chain box during every chain drill).
# Polls all 4 validators, records the block hash each node reports at every height, and at the
# end re-reads the whole observed range from every node. QBFT finality means: ONE hash per
# height, ever, on every node - any second hash at a height is a fork/reorg (FAIL).
#   ruby chain/watch.rb <name>      stop: touch /redteam/tmp/watch-<name>.stop
# Output: /docs/evidence/W8-chain-watch-<name>.json
require_relative "../lib/rt_chain"
E = RT::Eth
name = ARGV[0] || "drill"
stop = File.expand_path("../tmp/watch-#{name}.stop", __dir__)
File.delete(stop) if File.exist?(stop)
seen = Hash.new { |h, k| h[k] = {} }   # height => { node => hash }
last = {}
samples = 0
down = Hash.new(0)
t0 = Time.now
lo = nil
hi = 0
until File.exist?(stop) || Time.now - t0 > Integer(ENV.fetch("WATCH_MAX_S", "3600"))
  E::NODES.each_with_index do |u, i|
    h = E.rpc(u, "eth_blockNumber", timeout: 1)["result"]&.to_i(16)
    unless h
      down[i + 1] += 1
      next
    end
    from = [last[i] ? last[i] + 1 : h - 5, 0].max
    next if from > h
    from = h - 200 if h - from > 200
    E.block_hashes(u, from, h).each { |height, hash| seen[height][i + 1] = hash }
    lo = [lo || from, from].min
    hi = [hi, h].max
    last[i] = h
  end
  samples += 1
  sleep 0.5
end
# Final sweep: every node, every height observed during the drill.
final = {}
E::NODES.each_with_index do |u, i|
  next unless E.rpc(u, "eth_blockNumber", timeout: 2)["result"]
  E.block_hashes(u, lo || 0, hi).each { |height, hash| (final[height] ||= {})[i + 1] = hash }
end
conflicts = []
((lo || 0)..hi).each do |h|
  hashes = (seen[h].values + final.fetch(h, {}).values).uniq
  conflicts << { height: h, live: seen[h], final: final[h] } if hashes.size > 1
end
out = { name:, started_at: t0.utc.iso8601, finished_at: Time.now.utc.iso8601, samples:, heights: [lo, hi],
        heights_observed: seen.size, conflicting_heights: conflicts.size, conflicts: conflicts.first(20),
        unreachable_polls_by_node: down, final_sweep_nodes: final.values.flat_map(&:keys).uniq.sort,
        verdict: conflicts.empty? ? "PASS: one hash per height on every node (no fork, no reorg)" : "FAIL: conflicting block hashes" }
File.write(File.join(RT::OUT, "W8-chain-watch-#{name}.json"), JSON.pretty_generate(out))
puts JSON.generate(out.except(:conflicts))
