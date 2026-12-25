# W3 (ledger at scale): balance checkpoints for HOT accounts (track_balance = false).
#
# A hot account's balance is "computed on read" = SUM of all its postings, forever.
# At 100 payments/s that is 8.6 M rows a day for one merchant. A checkpoint stores the
# balance of every posting written by a transaction that had FINISHED when the
# checkpoint was taken; a read then only sums the postings after it:
#
#   balance = checkpoint.balance_minor + SUM(postings WHERE txid >= checkpoint.txid_horizon)
#
# Why a transaction id (xid8) and not posting.id or created_at: ids and timestamps are
# assigned BEFORE commit, so a slow transaction can commit a posting with a LOWER id
# after a checkpoint was cut -> it would be skipped forever. pg_snapshot_xmin() is the
# oldest transaction still running: every transaction below it has finished, so the set
# "postings with txid < horizon" can never grow again. That makes a checkpoint
# deterministic and re-checkable at any time (LedgerVerifier: balance_checkpoints).
#
#  * postings.txid      xid8, set by a BEFORE INSERT trigger to pg_current_xact_id()
#                       (the app cannot choose it). Existing rows get 0: they were all
#                       committed long before any checkpoint, so "< horizon" is true.
#  * balance_checkpoints append-only (same trigger as the ledger), INSERT-only for the app.
class CreateBalanceCheckpoints < ActiveRecord::Migration[8.1]
  def up
    execute <<~SQL
      ALTER TABLE postings ADD COLUMN txid xid8 NOT NULL DEFAULT '0'::xid8;   -- constant default: no table rewrite
      ALTER TABLE postings ALTER COLUMN txid SET DEFAULT pg_current_xact_id();

      CREATE FUNCTION postings_stamp_txid() RETURNS trigger AS $$
      BEGIN
        NEW.txid := pg_current_xact_id();   -- never trust a client-supplied value
        RETURN NEW;
      END $$ LANGUAGE plpgsql;
      CREATE TRIGGER postings_stamp_txid BEFORE INSERT ON postings
        FOR EACH ROW EXECUTE FUNCTION postings_stamp_txid();

      CREATE INDEX index_postings_account_txid ON postings (account_id, txid) INCLUDE (direction, amount_minor);

      CREATE TABLE balance_checkpoints (
        id             bigserial PRIMARY KEY,
        account_id     bigint NOT NULL REFERENCES accounts(id),
        txid_horizon   xid8   NOT NULL,
        balance_minor  bigint NOT NULL,
        postings_count bigint NOT NULL,
        created_at     timestamp(6) NOT NULL
      );
      CREATE UNIQUE INDEX index_balance_checkpoints_on_account_horizon ON balance_checkpoints (account_id, txid_horizon);
      CREATE TRIGGER balance_checkpoints_append_only BEFORE UPDATE OR DELETE ON balance_checkpoints
        FOR EACH ROW EXECUTE FUNCTION ledger_forbid_change();
    SQL
    if select_value("SELECT 1 FROM pg_roles WHERE rolname = 'qasidpay_app'")
      execute "GRANT SELECT, INSERT ON balance_checkpoints TO qasidpay_app"
      execute "REVOKE UPDATE, DELETE, TRUNCATE ON balance_checkpoints FROM qasidpay_app"
      execute "GRANT USAGE, SELECT ON SEQUENCE balance_checkpoints_id_seq TO qasidpay_app"
    end
  end

  def down
    execute <<~SQL
      DROP TABLE balance_checkpoints;
      DROP TRIGGER postings_stamp_txid ON postings;
      DROP FUNCTION postings_stamp_txid();
      DROP INDEX index_postings_account_txid;
      ALTER TABLE postings DROP COLUMN txid;
    SQL
  end
end
