# Prints QasidChain measurements as JSON (run inside the web container).
#   SINCE=<iso8601>  only settlements/anchors created after this time
since = ENV["SINCE"].present? ? Time.zone.parse(ENV["SINCE"]) : 1.hour.ago
cid = Chain.chain_id
pct = lambda do |scope, col|
  r = ActiveRecord::Base.connection.select_one(<<~SQL)
    SELECT count(*) n, round(avg(v)) avg, percentile_cont(0.5) WITHIN GROUP (ORDER BY v) p50,
           percentile_cont(0.95) WITHIN GROUP (ORDER BY v) p95, percentile_cont(0.99) WITHIN GROUP (ORDER BY v) p99, max(v) max
      FROM (#{scope.select("#{col} AS v").to_sql}) s
  SQL
  r.transform_values { |v| v.is_a?(String) ? v.to_f.round : v&.round }
end
legs = Chain::Settlement.where(chain_id: cid, kind: "instant").where("created_at >= ?", since)
settle_ms = PaymentIntent.where(settlement_state: "settled").where("succeeded_at >= ?", since)
                         .select("EXTRACT(EPOCH FROM (settled_at - succeeded_at)) * 1000 AS v")
ledger = ActiveRecord::Base.connection.select_one(<<~SQL)
  SELECT count(*) n, percentile_cont(0.5) WITHIN GROUP (ORDER BY v) p50, percentile_cont(0.95) WITHIN GROUP (ORDER BY v) p95, max(v) max
    FROM (#{settle_ms.to_sql}) s
SQL
txs = Chain::Tx.where(chain_id: cid, kind: "settlement").where("created_at >= ?", since)
out = {
  measured_at: Time.current.iso8601, since: since.iso8601, chain_id: cid,
  settlement_finality_ms: pct.(legs.where(status: "confirmed"), :finality_ms).merge(note: "payment succeeded (ledger commit) -> receipt in a final QBFT block"),
  ledger_settlement_ms: ledger.transform_values { |v| v.to_f.round }.merge(note: "payment succeeded -> instant settlement entry committed"),
  anchor_lag_ms: pct.(Chain::Anchor.where(chain_id: cid, status: "confirmed").where("created_at >= ?", since), :lag_ms).merge(note: "ledger block sealed -> anchor final on-chain"),
  legs: legs.group(:status).count, settlement_txs: txs.count,
  legs_per_tx: txs.count.zero? ? nil : (txs.sum(:items_count).to_f / txs.count).round(1),
  gas_per_settlement_tx: txs.where(status: "confirmed").average(:gas_used)&.round,
  unconfirmed_open_txs: Chain::Tx.open.where(chain_id: cid).count,
  duplicates: { settlement_refs: Chain::Settlement.group(:chain_id, :mode, :reference).having("count(*) > 1").count.size,
                anchor_heights: Chain::Anchor.group(:chain_id, :mode, :height).having("count(*) > 1").count.size },
  chain_height: (Chain.rpc.call("eth_blockNumber").to_i(16) rescue nil)
}
puts JSON.pretty_generate(out)
