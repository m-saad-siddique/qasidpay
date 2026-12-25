# QasidChain: instant settlement + on-chain anchoring/settlement receipts.
#
#  merchants.settlement_speed   instant | daily
#  payment_intents.settlement_state  NULL (daily batch) | due (instant, waiting) | settled
#  chain_contracts   deployed contract addresses per chain id
#  chain_txs         outbox of SIGNED transactions (raw bytes kept -> exact re-broadcast)
#  chain_anchors     one row per sealed LedgerBlock -> its on-chain anchor
#  chain_settlements one row per settlement leg -> its on-chain receipt
#  chain_blocks      explorer index of the chain's blocks (pruned)
class CreateQasidChain < ActiveRecord::Migration[8.1]
  def change
    add_column :merchants, :settlement_speed, :string, null: false, default: "daily"
    add_check_constraint :merchants, "settlement_speed IN ('instant','daily')", name: "merchants_settlement_speed_valid"

    add_column :payment_intents, :settlement_state, :string
    add_column :payment_intents, :settled_at, :datetime
    add_reference :payment_intents, :settlement_entry, foreign_key: { to_table: :journal_entries }, index: false
    add_check_constraint :payment_intents, "settlement_state IS NULL OR settlement_state IN ('due','settled')", name: "pi_settlement_state_valid"
    add_index :payment_intents, :id, where: "settlement_state = 'due'", name: "index_payment_intents_settlement_due"

    create_table :chain_contracts do |t|
      t.bigint :chain_id, null: false
      t.string :name, null: false
      t.string :address, null: false
      t.string :tx_hash
      t.bigint :block_number
      t.string :code_sha256, null: false
      t.timestamps
    end
    add_index :chain_contracts, [:chain_id, :name], unique: true

    create_table :chain_txs do |t|
      t.bigint :chain_id, null: false
      t.string :kind, null: false                       # deploy | anchor | settlement
      t.string :status, null: false, default: "signed"  # signed | sent | confirmed | reverted
      t.string :from_address, null: false
      t.string :to_address
      t.bigint :nonce, null: false
      t.string :tx_hash, null: false
      t.text :raw_tx, null: false
      t.integer :items_count, null: false, default: 1
      t.bigint :block_number
      t.string :block_hash
      t.bigint :gas_used
      t.string :revert_reason
      t.integer :send_attempts, null: false, default: 0
      t.datetime :sent_at
      t.datetime :confirmed_at
      t.timestamps
    end
    add_index :chain_txs, [:chain_id, :from_address, :nonce], unique: true
    add_index :chain_txs, :tx_hash, unique: true
    add_index :chain_txs, :id, where: "status IN ('signed','sent')", name: "index_chain_txs_open"
    add_index :chain_txs, [:chain_id, :block_number]
    add_check_constraint :chain_txs, "status IN ('signed','sent','confirmed','reverted')", name: "chain_txs_status_valid"

    create_table :chain_anchors do |t|
      t.references :ledger_block, null: false, foreign_key: true, index: { unique: true }
      t.bigint :chain_id, null: false
      t.string :mode, null: false
      t.bigint :height, null: false
      t.string :block_hash, null: false
      t.references :chain_tx, foreign_key: { to_table: :chain_txs }
      t.string :status, null: false, default: "queued"   # queued | sent | confirmed | failed
      t.datetime :sealed_at, null: false
      t.datetime :confirmed_at
      t.integer :lag_ms
      t.timestamps
    end
    add_index :chain_anchors, [:chain_id, :mode, :height], unique: true
    add_index :chain_anchors, [:mode, :height], where: "status <> 'confirmed'", name: "index_chain_anchors_open"
    add_check_constraint :chain_anchors, "status IN ('queued','sent','confirmed','failed')", name: "chain_anchors_status_valid"

    create_table :chain_settlements do |t|
      t.bigint :chain_id, null: false
      t.string :reference, null: false            # ledger reference of the leg
      t.string :ref_hash, null: false             # sha256(mode:reference), the on-chain key
      t.string :kind, null: false                 # instant | refund | batch
      t.string :mode, null: false
      t.references :merchant, null: false, foreign_key: true
      t.string :merchant_hash, null: false
      t.references :payment_intent, foreign_key: true
      t.references :journal_entry, null: false, foreign_key: true
      t.bigint :amount_minor, null: false
      t.datetime :ledger_at, null: false
      t.datetime :origin_at                       # payment succeeded: start of the finality clock
      t.references :chain_tx, foreign_key: { to_table: :chain_txs }
      t.string :status, null: false, default: "queued"   # queued | sent | confirmed | failed
      t.datetime :confirmed_at
      t.integer :finality_ms
      t.timestamps
    end
    add_index :chain_settlements, [:chain_id, :mode, :reference], unique: true
    add_index :chain_settlements, [:chain_id, :ref_hash], unique: true
    add_index :chain_settlements, :id, where: "status = 'queued'", name: "index_chain_settlements_queued"
    add_check_constraint :chain_settlements, "amount_minor > 0", name: "chain_settlements_positive"
    add_check_constraint :chain_settlements, "kind IN ('instant','refund','batch')", name: "chain_settlements_kind_valid"
    add_check_constraint :chain_settlements, "status IN ('queued','sent','confirmed','failed')", name: "chain_settlements_status_valid"

    create_table :chain_blocks do |t|
      t.bigint :chain_id, null: false
      t.bigint :number, null: false
      t.string :block_hash, null: false
      t.string :parent_hash, null: false
      t.string :proposer
      t.integer :tx_count, null: false, default: 0
      t.bigint :gas_used, null: false, default: 0
      t.datetime :minted_at, null: false
      t.datetime :observed_at, null: false
    end
    add_index :chain_blocks, [:chain_id, :number], unique: true
  end
end
