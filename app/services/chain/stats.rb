# Numbers for the explorer: finality (payment succeeded -> on-chain receipt),
# anchoring lag (ledger block sealed -> anchor confirmed), throughput, queue depth.
module Chain
  module Stats
    WINDOW = 500
    RECENT = 1.hour   # p50/p95 over the last hour: one-off catch-up (backfill, outages) must not mask current health

    TTL = 2.seconds   # W6: every explorer poller (2 s each), the ops page and the relayer's broadcaster share one computation

    module_function

    # W6: computed at most once per TTL across all processes (Solid Cache) instead of once per
    # poll per visitor, and the open/failed counts use the partial index
    # index_chain_settlements_not_confirmed (index-only scan of a handful of rows instead of a
    # sequential scan of every leg). EXPLAIN before/after: docs/evidence/W6-chain-stats-explain.txt.
    def current(chain_id: Chain.chain_id)
      Rails.cache.fetch(["chain_stats/v2", chain_id], expires_in: TTL, race_condition_ttl: 1.second) { compute(chain_id:) }
    end

    def compute(chain_id: Chain.chain_id)
      since = RECENT.ago
      fin = percentiles(Chain::Settlement.where(chain_id:, status: "confirmed", kind: "instant").where(updated_at: since..).order(updated_at: :desc).limit(WINDOW), :finality_ms)
      lag = percentiles(Chain::Anchor.where(chain_id:, status: "confirmed").where.not(lag_ms: nil).where(updated_at: since..).order(id: :desc).limit(WINDOW), :lag_ms)
      head = Chain::Block.where(chain_id:).order(number: :desc).first
      {
        head: head&.number, head_at: head&.minted_at,
        blocks_minute: Chain::Block.where(chain_id:).where("minted_at > ?", 1.minute.ago).count,
        finality_p50: fin[0], finality_p95: fin[1], finality_n: fin[2],
        anchor_p50: lag[0], anchor_p95: lag[1],
        anchors: Chain::Anchor.where(chain_id:, status: "confirmed").count,
        anchors_open: Chain::Anchor.where(chain_id:).where.not(status: "confirmed").count,
        legs: Chain::Settlement.where(chain_id:, status: "confirmed").count,
        **open_and_failed(chain_id),
        txs: Chain::Tx.where(chain_id:, status: "confirmed").count,
        recent_finality: Chain::Settlement.where(chain_id:, status: "confirmed", kind: "instant").order(updated_at: :desc).limit(60).pluck(:finality_ms).reverse   # W6: index_chain_settlements_instant_final
      }
    end

    # One index-only scan of the partial index (status <> 'confirmed').
    def open_and_failed(chain_id)
      counts = Chain::Settlement.where(chain_id:).where.not(status: "confirmed").group(:status).count
      { legs_open: counts.values_at("queued", "sent").sum(&:to_i), legs_failed: counts["failed"].to_i }
    end

    # [p50, p95, n] over the given scope (one SQL round trip).
    def percentiles(scope, col)
      row = Chain::Settlement.connection.select_one(<<~SQL)
        SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY v) AS p50,
               percentile_cont(0.95) WITHIN GROUP (ORDER BY v) AS p95, count(*) AS n
          FROM (#{scope.select("#{col} AS v").to_sql}) s
      SQL
      [row["p50"]&.to_f&.round, row["p95"]&.to_f&.round, row["n"].to_i]
    end
  end
end
