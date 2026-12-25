# Second, independent lock on history: the runtime role (qasidpay_app) may only
# INSERT into the ledger and the audit log (and set journal_entries.ledger_block_id
# when sealing). The table owner (the migrator role running this) can grant/revoke.
# bin/vault-init applies the same rules (deploy/postgres/grants.sql); this migration
# keeps a fresh install - tables created after the roles - just as tight.
class HardenRuntimeRole < ActiveRecord::Migration[8.1]
  APPEND_ONLY = %w[postings journal_entries ledger_blocks audit_logs].freeze

  def up
    return unless select_value("SELECT 1 FROM pg_roles WHERE rolname = 'qasidpay_app'")
    APPEND_ONLY.each { |t| execute "REVOKE UPDATE, DELETE, TRUNCATE ON #{t} FROM qasidpay_app" }
    execute "GRANT UPDATE (ledger_block_id) ON journal_entries TO qasidpay_app"
    execute "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON schema_migrations, ar_internal_metadata FROM qasidpay_app"
    # ops approvals: rows are updated as they move through the workflow, never deleted
    execute "REVOKE DELETE, TRUNCATE ON ops_approvals FROM qasidpay_app"
  end

  def down; end
end
