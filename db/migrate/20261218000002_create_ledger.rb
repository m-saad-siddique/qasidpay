# The double-entry ledger: the single source of truth for money.
#
#  accounts        one row per "bucket" of money (a wallet, a merchant's pending
#                  balance, the bank trust account, fee revenue ...)
#  journal_entries one business event (a transfer, a payment). Immutable.
#  postings        the debit/credit lines of an entry. Immutable.
#  ledger_blocks   blockchain-style seals: every few seconds the unsealed entries
#                  are grouped, hashed into a Merkle root and chained to the
#                  previous block. Any later edit breaks the chain.
#
# The database itself enforces the rules (not just Ruby):
#  * debits == credits per entry      (deferred constraint trigger)
#  * no UPDATE / DELETE on history    (trigger)
#  * no negative customer balance     (CHECK)
#  * no duplicate business reference  (UNIQUE)
class CreateLedger < ActiveRecord::Migration[8.1]
  def change
    create_table :accounts do |t|
      t.string  :code, null: false                 # e.g. wallet:42:test
      t.string  :name, null: false
      t.string  :kind, null: false                 # asset | liability | revenue
      t.string  :mode, null: false                 # test | live (sandbox is a separate book)
      t.string  :currency, null: false, default: "PKR"
      t.references :user, foreign_key: true
      t.references :merchant, foreign_key: true
      t.boolean :allow_negative, null: false, default: false
      t.boolean :track_balance, null: false, default: true   # false = hot account, balance computed on read
      t.bigint  :balance_minor, null: false, default: 0       # paisa. NEVER floats for money.
      t.integer :lock_version, null: false, default: 0
      t.timestamps
    end
    add_index :accounts, :code, unique: true
    add_check_constraint :accounts, "allow_negative OR balance_minor >= 0", name: "accounts_no_overdraft"
    add_check_constraint :accounts, "kind IN ('asset','liability','revenue')", name: "accounts_kind_valid"
    add_check_constraint :accounts, "mode IN ('test','live')", name: "accounts_mode_valid"

    create_table :ledger_blocks do |t|
      t.bigint  :height, null: false
      t.string  :mode, null: false
      t.string  :prev_hash, null: false
      t.string  :merkle_root, null: false
      t.string  :block_hash, null: false
      t.integer :entries_count, null: false
      t.bigint  :first_entry_id, null: false
      t.bigint  :last_entry_id, null: false
      t.datetime :sealed_at, null: false
    end
    add_index :ledger_blocks, [:mode, :height], unique: true

    create_table :journal_entries do |t|
      t.string  :kind, null: false                 # topup | transfer | payment | refund | payout ...
      t.string  :mode, null: false
      t.string  :reference, null: false            # business key, e.g. transfer:9f1c...
      t.string  :description
      t.jsonb   :metadata, null: false, default: {}
      t.string  :entry_hash, null: false           # sha256 of the canonical entry
      t.references :ledger_block, foreign_key: true
      t.datetime :created_at, null: false
    end
    add_index :journal_entries, [:mode, :reference], unique: true
    add_index :journal_entries, [:mode, :id], where: "ledger_block_id IS NULL", name: "index_journal_entries_unsealed"

    create_table :postings do |t|
      t.references :journal_entry, null: false, foreign_key: true
      t.references :account, null: false, foreign_key: true, index: false
      t.string  :direction, null: false            # debit | credit
      t.bigint  :amount_minor, null: false
      t.string  :currency, null: false, default: "PKR"
      t.datetime :created_at, null: false
    end
    add_index :postings, [:account_id, :id]
    add_check_constraint :postings, "amount_minor > 0", name: "postings_positive"
    add_check_constraint :postings, "direction IN ('debit','credit')", name: "postings_direction_valid"

    reversible do |dir|
      dir.up do
        execute <<~SQL
          -- 1) History is append-only. The only allowed change is sealing:
          --    journal_entries.ledger_block_id going from NULL to a block id.
          CREATE FUNCTION ledger_forbid_change() RETURNS trigger AS $$
          BEGIN
            IF TG_TABLE_NAME = 'journal_entries' AND TG_OP = 'UPDATE'
               AND OLD.ledger_block_id IS NULL AND NEW.ledger_block_id IS NOT NULL
               AND (to_jsonb(OLD) - 'ledger_block_id') = (to_jsonb(NEW) - 'ledger_block_id') THEN
              RETURN NEW;
            END IF;
            RAISE EXCEPTION 'ledger history is append-only (% on %)', TG_OP, TG_TABLE_NAME
              USING ERRCODE = 'restrict_violation';
          END $$ LANGUAGE plpgsql;

          CREATE TRIGGER postings_append_only BEFORE UPDATE OR DELETE ON postings
            FOR EACH ROW EXECUTE FUNCTION ledger_forbid_change();
          CREATE TRIGGER journal_entries_append_only BEFORE UPDATE OR DELETE ON journal_entries
            FOR EACH ROW EXECUTE FUNCTION ledger_forbid_change();
          CREATE TRIGGER ledger_blocks_append_only BEFORE UPDATE OR DELETE ON ledger_blocks
            FOR EACH ROW EXECUTE FUNCTION ledger_forbid_change();

          -- 2) Every entry must balance: sum(debits) = sum(credits), and at least 2 lines.
          --    DEFERRABLE INITIALLY DEFERRED = checked at COMMIT, after all lines exist.
          CREATE FUNCTION ledger_check_balanced() RETURNS trigger AS $$
          DECLARE d bigint; c bigint; n int;
          BEGIN
            SELECT COALESCE(SUM(amount_minor) FILTER (WHERE direction='debit'),0),
                   COALESCE(SUM(amount_minor) FILTER (WHERE direction='credit'),0),
                   COUNT(*)
              INTO d, c, n FROM postings WHERE journal_entry_id = NEW.id;
            IF n < 2 OR d <> c THEN
              RAISE EXCEPTION 'unbalanced journal entry %: debits=% credits=% lines=%', NEW.id, d, c, n
                USING ERRCODE = 'check_violation';
            END IF;
            RETURN NULL;
          END $$ LANGUAGE plpgsql;

          CREATE CONSTRAINT TRIGGER journal_entries_balanced
            AFTER INSERT ON journal_entries DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW EXECUTE FUNCTION ledger_check_balanced();
        SQL
      end
      dir.down do
        execute "DROP TRIGGER IF EXISTS journal_entries_balanced ON journal_entries"
        execute "DROP TRIGGER IF EXISTS postings_append_only ON postings"
        execute "DROP TRIGGER IF EXISTS journal_entries_append_only ON journal_entries"
        execute "DROP TRIGGER IF EXISTS ledger_blocks_append_only ON ledger_blocks"
        execute "DROP FUNCTION IF EXISTS ledger_check_balanced(); DROP FUNCTION IF EXISTS ledger_forbid_change();"
      end
    end
  end
end
