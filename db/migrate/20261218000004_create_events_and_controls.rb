# Outbox events + webhooks, audit trail, risk alerts, reconciliation.
class CreateEventsAndControls < ActiveRecord::Migration[8.1]
  def change
    # Transactional outbox: written in the SAME transaction as the money change,
    # so an event exists if and only if the change committed.
    create_table :events do |t|
      t.string :public_id, null: false
      t.string :mode, null: false
      t.references :merchant, foreign_key: true
      t.string :event_type, null: false
      t.jsonb  :payload, null: false
      t.datetime :created_at, null: false
    end
    add_index :events, :public_id, unique: true

    create_table :webhook_endpoints do |t|
      t.references :merchant, null: false, foreign_key: true
      t.string :mode, null: false
      t.string :url, null: false
      t.text   :secret, null: false               # encrypted
      t.boolean :enabled, null: false, default: true
      t.timestamps
    end

    create_table :webhook_deliveries do |t|
      t.references :event, null: false, foreign_key: true
      t.references :webhook_endpoint, null: false, foreign_key: true
      t.string  :status, null: false, default: "pending"  # pending | delivered | failed
      t.integer :attempts, null: false, default: 0
      t.datetime :next_attempt_at
      t.integer :response_code
      t.string  :last_error
      t.timestamps
    end
    add_index :webhook_deliveries, [:event_id, :webhook_endpoint_id], unique: true
    add_index :webhook_deliveries, [:status, :next_attempt_at]

    # Audit log, itself hash-chained (who did what, when, from where).
    create_table :audit_logs do |t|
      t.references :user, foreign_key: true
      t.string :action, null: false
      t.string :subject
      t.string :ip_address
      t.jsonb  :details, null: false, default: {}
      t.string :prev_hash, null: false
      t.string :row_hash, null: false
      t.datetime :created_at, null: false
    end

    create_table :risk_alerts do |t|
      t.references :user, foreign_key: true
      t.string :rule, null: false
      t.string :severity, null: false
      t.string :decision, null: false              # blocked | review | allowed
      t.jsonb  :details, null: false, default: {}
      t.string :status, null: false, default: "open"
      t.timestamps
    end

    create_table :reconciliation_runs do |t|
      t.string :mode, null: false
      t.integer :bank_count, null: false
      t.integer :ledger_count, null: false
      t.integer :matched, null: false
      t.jsonb :mismatches, null: false, default: []
      t.string :status, null: false
      t.timestamps
    end

    reversible do |dir|
      dir.up do
        execute <<~SQL
          CREATE TRIGGER audit_logs_append_only BEFORE UPDATE OR DELETE ON audit_logs
            FOR EACH ROW EXECUTE FUNCTION ledger_forbid_change();
        SQL
      end
      dir.down { execute "DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs" }
    end
  end
end
