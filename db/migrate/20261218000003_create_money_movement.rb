# Business objects that *ask* the ledger to move money.
class CreateMoneyMovement < ActiveRecord::Migration[8.1]
  def change
    # Idempotency: the same (scope, key) can only ever run once.
    create_table :idempotency_keys do |t|
      t.string  :scope, null: false               # user:12 | merchant:3:test
      t.string  :key, null: false
      t.string  :fingerprint, null: false         # sha256(method|path|body) - same key + different body = 422
      t.string  :status, null: false, default: "started"   # started | finished
      t.integer :response_status
      t.jsonb   :response_body
      t.datetime :locked_until
      t.timestamps
    end
    add_index :idempotency_keys, [:scope, :key], unique: true

    create_table :transfers do |t|
      t.string  :public_id, null: false
      t.string  :mode, null: false, default: "live"
      t.references :sender, null: false, foreign_key: { to_table: :users }
      t.references :recipient, null: false, foreign_key: { to_table: :users }
      t.bigint  :amount_minor, null: false
      t.string  :currency, null: false, default: "PKR"
      t.string  :status, null: false              # completed | rejected
      t.string  :note
      t.string  :failure_reason
      t.references :journal_entry, foreign_key: true
      t.timestamps
    end
    add_index :transfers, :public_id, unique: true
    add_index :transfers, [:sender_id, :created_at]
    add_check_constraint :transfers, "amount_minor > 0", name: "transfers_positive"

    create_table :payment_intents do |t|
      t.string  :public_id, null: false           # pi_...
      t.references :merchant, null: false, foreign_key: true
      t.string  :mode, null: false
      t.bigint  :amount_minor, null: false
      t.bigint  :fee_minor, null: false, default: 0
      t.bigint  :refunded_minor, null: false, default: 0
      t.string  :currency, null: false, default: "PKR"
      t.string  :status, null: false, default: "requires_payment"
      t.string  :description
      t.string  :client_secret_digest, null: false
      t.references :customer, foreign_key: { to_table: :users }
      t.references :journal_entry, foreign_key: true
      t.string  :failure_code
      t.jsonb   :metadata, null: false, default: {}
      t.integer :lock_version, null: false, default: 0
      t.datetime :succeeded_at
      t.timestamps
    end
    add_index :payment_intents, :public_id, unique: true
    add_index :payment_intents, [:merchant_id, :mode, :created_at]
    add_check_constraint :payment_intents, "amount_minor > 0", name: "pi_positive"
    add_check_constraint :payment_intents, "refunded_minor <= amount_minor", name: "pi_refund_cap"
    add_check_constraint :payment_intents,
      "status IN ('requires_payment','processing','succeeded','failed','canceled','refunded','partially_refunded')",
      name: "pi_status_valid"

    create_table :refunds do |t|
      t.string :public_id, null: false
      t.references :payment_intent, null: false, foreign_key: true
      t.bigint :amount_minor, null: false
      t.string :status, null: false
      t.references :journal_entry, foreign_key: true
      t.timestamps
    end
    add_index :refunds, :public_id, unique: true

    # Money crossing the boundary with the (simulated) bank: top-ups and payouts.
    create_table :bank_transfers do |t|
      t.string  :public_id, null: false
      t.string  :direction, null: false           # inbound | outbound
      t.string  :mode, null: false
      t.string  :status, null: false              # pending | completed | failed
      t.bigint  :amount_minor, null: false
      t.string  :iban_masked
      t.references :user, foreign_key: true
      t.references :merchant, foreign_key: true
      t.string  :external_ref                     # bank's id for this transfer
      t.references :journal_entry, foreign_key: true
      t.references :completion_entry, foreign_key: { to_table: :journal_entries }
      t.integer :attempts, null: false, default: 0
      t.string  :failure_reason
      t.timestamps
    end
    add_index :bank_transfers, :public_id, unique: true
    add_index :bank_transfers, :external_ref, unique: true

    # Every inbound bank callback is stored once. A duplicate delivery hits the
    # unique index and is acknowledged without doing anything.
    create_table :inbound_webhooks do |t|
      t.string :provider, null: false
      t.string :external_id, null: false
      t.jsonb  :payload, null: false
      t.datetime :processed_at
      t.timestamps
    end
    add_index :inbound_webhooks, [:provider, :external_id], unique: true

    create_table :settlement_batches do |t|
      t.references :merchant, null: false, foreign_key: true
      t.string :mode, null: false
      t.date   :business_date, null: false
      t.bigint :net_minor, null: false
      t.integer :payments_count, null: false, default: 0
      t.string :status, null: false               # paying | paid | failed | empty
      t.references :bank_transfer, foreign_key: true
      t.timestamps
    end
    add_index :settlement_batches, [:merchant_id, :mode, :business_date], unique: true
  end
end
