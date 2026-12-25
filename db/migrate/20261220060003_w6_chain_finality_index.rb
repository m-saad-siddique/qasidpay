# W6: the explorer's finality percentiles and sparkline read "the latest confirmed instant
# legs" - after the count fix they were the top statement by total time in the final bench
# (37 ms mean, full scan of chain_settlements). A partial index on exactly those rows, newest
# first, with finality_ms included, makes both an index-only range scan. Built CONCURRENTLY.
class W6ChainFinalityIndex < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def up
    execute <<~SQL
      CREATE INDEX CONCURRENTLY IF NOT EXISTS index_chain_settlements_instant_final
        ON chain_settlements (chain_id, updated_at DESC) INCLUDE (finality_ms)
        WHERE status = 'confirmed' AND kind = 'instant'
    SQL
  end

  def down
    execute "DROP INDEX CONCURRENTLY IF EXISTS index_chain_settlements_instant_final"
  end
end
