# W3 (performance): indexes chosen from pg_stat_statements on the benchmark load
# (docs/evidence/W3-baseline-*-top-queries.txt, W3-explain-*.txt).
#
#  * Redundant indexes cost a write on EVERY insert of a hot table and buy nothing,
#    because a composite index with the same leading column serves the same lookups:
#      transfers(sender_id)              <- transfers(sender_id, created_at)
#      payment_intents(merchant_id)      <- payment_intents(merchant_id, mode, created_at)
#      credit_lines(user_id)             <- UNIQUE credit_lines(user_id, mode)
#      webhook_deliveries(event_id)      <- UNIQUE webhook_deliveries(event_id, webhook_endpoint_id)
#  * Covering index for the per-transfer risk + daily-limit queries: the sender's
#    recent transfers are answered from the index alone (index-only scan), no heap visits.
#  * CONCURRENTLY: no write lock on hot tables while the index builds (zero-downtime DDL).
class W3IndexTuning < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def up
    execute <<~SQL
      CREATE INDEX CONCURRENTLY IF NOT EXISTS index_transfers_sender_recent
        ON transfers (sender_id, created_at) INCLUDE (status, amount_minor)
    SQL
    execute "DROP INDEX CONCURRENTLY IF EXISTS index_transfers_on_sender_id_and_created_at"
    execute "DROP INDEX CONCURRENTLY IF EXISTS index_transfers_on_sender_id"
    execute "DROP INDEX CONCURRENTLY IF EXISTS index_payment_intents_on_merchant_id"
    execute "DROP INDEX CONCURRENTLY IF EXISTS index_credit_lines_on_user_id"
    execute "DROP INDEX CONCURRENTLY IF EXISTS index_webhook_deliveries_on_event_id"
  end

  def down
    add_index :transfers, [:sender_id, :created_at], algorithm: :concurrently, if_not_exists: true
    add_index :transfers, :sender_id, algorithm: :concurrently, if_not_exists: true
    add_index :payment_intents, :merchant_id, algorithm: :concurrently, if_not_exists: true
    add_index :credit_lines, :user_id, algorithm: :concurrently, if_not_exists: true
    add_index :webhook_deliveries, :event_id, algorithm: :concurrently, if_not_exists: true
    execute "DROP INDEX CONCURRENTLY IF EXISTS index_transfers_sender_recent"
  end
end
