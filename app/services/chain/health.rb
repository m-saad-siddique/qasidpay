# Per-validator health: reachable?, head block, peer count, RPC latency, blocks
# proposed. Written to the shared cache by the relayer every ~2 s; the explorer
# reads it (and probes live itself if the cache is stale, e.g. relayer down).
module Chain
  module Health
    CACHE_KEY = "qasidchain:health:v1"

    module_function

    def snapshot(rpc: Chain.rpc)
      nodes = Chain.nodes
      metrics = begin
        rpc.call("qbft_getSignerMetrics").to_h { |m| [m["address"].downcase, m] }
      rescue Chain::Error
        {}
      end
      validators = begin
        rpc.call("qbft_getValidatorsByBlockNumber", "latest").map(&:downcase)
      rescue Chain::Error
        []
      end
      checked = nodes.map do |n|
        Thread.new do   # probe in parallel: one dead node must not delay the others
          Thread.current.report_on_exception = false
          t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          begin
            head, peers = %w[eth_blockNumber net_peerCount].map { |m| rpc.call_on(n["rpc"], m).to_i(16) }
            ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000).round(1)
            n.merge("up" => true, "head" => head, "peers" => peers, "latency_ms" => ms)
          rescue Chain::Error => e
            n.merge("up" => false, "error" => e.message.first(80))
          end
        end
      end.map(&:value)
      best = checked.filter_map { |n| n["head"] }.max
      checked.each do |n|
        m = metrics[n["address"].to_s.downcase] || {}
        n["proposed"] = m["proposedBlockCount"].to_s.to_i(16)
        n["last_proposed"] = m["lastProposedBlockNumber"].to_s.to_i(16)
        n["validator"] = validators.include?(n["address"].to_s.downcase)
        n["lag"] = best && n["head"] ? best - n["head"] : nil
      end
      up = checked.count { |n| n["up"] }
      { "nodes" => checked, "up" => up, "total" => checked.size, "head" => best,
        "quorum" => up >= quorum(checked.size), "fault_tolerance" => (checked.size - 1) / 3,
        "checked_at" => Time.current.iso8601(3) }
    end

    # QBFT needs > 2/3 of validators: 3 of 4.
    def quorum(n) = (2 * n) / 3 + 1

    def refresh!(rpc: Chain.rpc)
      snap = snapshot(rpc:)
      Rails.cache.write(CACHE_KEY, snap, expires_in: 1.minute)
      snap
    end

    def current(max_age: 8.seconds)
      snap = Rails.cache.read(CACHE_KEY)
      return snap if snap && Time.zone.parse(snap["checked_at"]) > max_age.ago
      Rails.cache.write(CACHE_KEY, snapshot, expires_in: 1.minute).then { Rails.cache.read(CACHE_KEY) }
    end
  end
end
