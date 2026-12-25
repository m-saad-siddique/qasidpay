# W6
# 1. Chain::Stats counted open/failed settlement legs with a sequential scan of every
#    leg ever written (~74k rows, 3rd by total time in W3's top queries). Open + failed
#    legs are a handful at any moment, so a PARTIAL index over just those rows makes the
#    count an index-only scan of a few entries. Built CONCURRENTLY: no write lock on a
#    table the relayer inserts into all the time (needs its own, non-transactional DDL).
# 2. Webhook endpoints can be archived (Stripe: "delete endpoint"): the row and its
#    delivery history stay (FK, audit), it never receives events again and is hidden.
class W6ChainOpenIndexAndEndpointArchive < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def up
    add_index :chain_settlements, [:chain_id, :status], where: "status <> 'confirmed'",
              name: "index_chain_settlements_not_confirmed", algorithm: :concurrently, if_not_exists: true
    add_index :chain_txs, [:chain_id, :status], where: "status <> 'confirmed'",
              name: "index_chain_txs_not_confirmed", algorithm: :concurrently, if_not_exists: true
    add_column :webhook_endpoints, :archived_at, :datetime, if_not_exists: true
  end

  def down
    remove_index :chain_settlements, name: "index_chain_settlements_not_confirmed", algorithm: :concurrently, if_exists: true
    remove_index :chain_txs, name: "index_chain_txs_not_confirmed", algorithm: :concurrently, if_exists: true
    remove_column :webhook_endpoints, :archived_at, if_exists: true
  end
end
