# Found by the course's tamper test: on `postings` the old trigger function raised
#   record "old" has no field "ledger_block_id"
# because PL/pgSQL does not short-circuit `TG_TABLE_NAME = ... AND OLD.ledger_block_id ...`.
# The change was still blocked, but with a misleading error. Nest the IFs so the
# journal_entries-only field is touched only for journal_entries.
class FixLedgerForbidChange < ActiveRecord::Migration[8.1]
  def up
    execute <<~SQL
      CREATE OR REPLACE FUNCTION ledger_forbid_change() RETURNS trigger AS $$
      BEGIN
        IF TG_TABLE_NAME = 'journal_entries' AND TG_OP = 'UPDATE' THEN
          IF OLD.ledger_block_id IS NULL AND NEW.ledger_block_id IS NOT NULL
             AND (to_jsonb(OLD) - 'ledger_block_id') = (to_jsonb(NEW) - 'ledger_block_id') THEN
            RETURN NEW;   -- sealing: the one allowed change
          END IF;
        END IF;
        RAISE EXCEPTION 'ledger history is append-only (% on %)', TG_OP, TG_TABLE_NAME
          USING ERRCODE = 'restrict_violation';
      END $$ LANGUAGE plpgsql;
    SQL
  end

  def down = raise(ActiveRecord::IrreversibleMigration)
end
