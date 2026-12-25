# W8 layers - controls (docs/upgrade/W8-parts/layers-controls.md):
#   1. continuous ledger-invariant monitor  -> ledger_monitor_states + money_out_freezes (two-person clear)
#   2. dual-control payouts / withdrawals   -> bank_transfers 'awaiting_approval' + ops_approvals 'large_payout'
#   3. per-merchant circuit breakers         -> merchant_breakers
#   6. write-ahead signed audit of every journal entry -> ledger_audit_records (per entry, keyed MAC,
#      written in the same transaction as the entry) + ledger_audit_seals (hash chain, signed by the
#      vault's transit key) + ledger_blocks.audit_* (the chain head is folded into the anchored block hash)
#
# Every guard here is in the DATABASE as well as in the code: a compromised app process (runtime
# role qasidpay_app) cannot clear a freeze or release a held payout without a recorded,
# executed four-eyes approval, and cannot edit or delete an audit row.
class W8LayersControls < ActiveRecord::Migration[8.1]
  def up
    # ---------------------------------------------------------------- four eyes: new actions
    execute "ALTER TABLE ops_approvals DROP CONSTRAINT IF EXISTS ops_approvals_action_valid"
    execute <<~SQL
      ALTER TABLE ops_approvals ADD CONSTRAINT ops_approvals_action_valid CHECK (action IN
        ('ledger_reversal', 'settlement_rerun', 'kyc_tier_change', 'freeze_clear', 'large_payout'))
    SQL
    # one approval per held payout (a second request for the same transfer is refused by the DB)
    execute "CREATE UNIQUE INDEX index_ops_approvals_one_per_held_payout ON ops_approvals ((params->>'bank_transfer_id')) WHERE action = 'large_payout'"
    execute "CREATE INDEX index_ops_approvals_pending_expiry ON ops_approvals (expires_at) WHERE status = 'pending'"

    # ---------------------------------------------------------------- 1. money-out freeze
    execute <<~SQL
      CREATE TABLE money_out_freezes (
        id                bigserial PRIMARY KEY,
        mode              varchar NOT NULL,
        status            varchar NOT NULL DEFAULT 'active',
        reason            text NOT NULL,
        checks            jsonb NOT NULL DEFAULT '[]',
        violations_count  integer NOT NULL DEFAULT 1,
        engaged_at        timestamp(6) NOT NULL,
        clear_approval_id bigint REFERENCES ops_approvals(id),
        cleared_by_id     bigint REFERENCES users(id),
        cleared_at        timestamp(6),
        created_at        timestamp(6) NOT NULL,
        updated_at        timestamp(6) NOT NULL,
        CONSTRAINT money_out_freezes_status_valid CHECK (status IN ('active', 'cleared')),
        CONSTRAINT money_out_freezes_mode_valid CHECK (mode IN ('test', 'live')),
        CONSTRAINT money_out_freezes_cleared_has_approval CHECK (status = 'active' OR (clear_approval_id IS NOT NULL AND cleared_by_id IS NOT NULL AND cleared_at IS NOT NULL))
      );
      CREATE UNIQUE INDEX index_money_out_freezes_one_active ON money_out_freezes (mode) WHERE status = 'active';

      -- History is kept: no DELETE; a cleared freeze never changes again; while active only the
      -- violation list may grow; clearing may only set the clear fields.
      CREATE FUNCTION w8_money_out_freeze_guard() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF TG_OP = 'DELETE' THEN
          RAISE EXCEPTION 'money-out freezes are history (DELETE refused)' USING ERRCODE = 'restrict_violation';
        END IF;
        IF OLD.status = 'cleared' THEN
          RAISE EXCEPTION 'a cleared money-out freeze is history' USING ERRCODE = 'restrict_violation';
        END IF;
        IF (to_jsonb(OLD) - ARRAY['status','checks','violations_count','clear_approval_id','cleared_by_id','cleared_at','updated_at'])
           <> (to_jsonb(NEW) - ARRAY['status','checks','violations_count','clear_approval_id','cleared_by_id','cleared_at','updated_at']) THEN
          RAISE EXCEPTION 'money-out freeze: only the violation list and the clear fields may change' USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.status = 'active' AND (NEW.clear_approval_id IS NOT NULL OR NEW.cleared_by_id IS NOT NULL) THEN
          RAISE EXCEPTION 'money-out freeze: clear fields only with status cleared' USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
      END $$;
      CREATE TRIGGER money_out_freezes_guard BEFORE UPDATE OR DELETE ON money_out_freezes
        FOR EACH ROW EXECUTE FUNCTION w8_money_out_freeze_guard();

      -- Two people: at COMMIT the clearing approval must be an executed freeze_clear for THIS
      -- freeze, decided by someone other than the requester, and the clearer is that decider.
      CREATE FUNCTION w8_money_out_freeze_four_eyes() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF NOT EXISTS (SELECT 1 FROM ops_approvals a
                        WHERE a.id = NEW.clear_approval_id AND a.action = 'freeze_clear' AND a.status = 'executed'
                          AND a.params->>'freeze_id' = NEW.id::text
                          AND a.decided_by_id IS NOT NULL AND a.decided_by_id <> a.requested_by_id
                          AND a.decided_by_id = NEW.cleared_by_id) THEN
          RAISE EXCEPTION 'money-out freeze % can only be cleared by an executed four-eyes approval', NEW.id
            USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NULL;
      END $$;
      CREATE CONSTRAINT TRIGGER money_out_freezes_four_eyes AFTER UPDATE ON money_out_freezes
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.status = 'cleared')
        EXECUTE FUNCTION w8_money_out_freeze_four_eyes();
    SQL

    # monitor watermarks (one row per book; mutable state, not history)
    execute <<~SQL
      CREATE TABLE ledger_monitor_states (
        mode          varchar PRIMARY KEY,
        audit_txid    bigint,
        entry_id      bigint NOT NULL DEFAULT 0,
        checkpoint_id bigint NOT NULL DEFAULT 0,
        seal_seq      bigint NOT NULL DEFAULT 0,
        runs          bigint NOT NULL DEFAULT 0,
        last_run_at   timestamp(6),
        last_ms       integer,
        last_ok       boolean,
        last_result   jsonb NOT NULL DEFAULT '{}',
        updated_at    timestamp(6) NOT NULL DEFAULT now()
      )
    SQL

    # ---------------------------------------------------------------- 2. dual control
    add_column :bank_transfers, :on_demand, :boolean, null: false, default: false
    execute <<~SQL
      ALTER TABLE bank_transfers ADD CONSTRAINT bank_transfers_held_never_sent
        CHECK (status <> 'awaiting_approval' OR external_ref IS NULL);
      CREATE INDEX index_bank_transfers_on_demand_recent ON bank_transfers (created_at) WHERE on_demand;

      -- A held payout leaves 'awaiting_approval' only to 'pending' (released) or 'failed' (rejected / expired).
      CREATE FUNCTION w8_bank_transfer_hold_guard() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF OLD.status = 'awaiting_approval' AND NEW.status NOT IN ('awaiting_approval', 'pending', 'failed') THEN
          RAISE EXCEPTION 'held payout % can only be released or cancelled (got %)', OLD.public_id, NEW.status
            USING ERRCODE = 'restrict_violation';
        END IF;
        IF NEW.status = 'awaiting_approval' AND OLD.status IS DISTINCT FROM 'awaiting_approval' THEN
          RAISE EXCEPTION 'a payout cannot go back on hold' USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
      END $$;
      CREATE TRIGGER bank_transfers_hold_guard BEFORE UPDATE OF status ON bank_transfers
        FOR EACH ROW WHEN (OLD.status = 'awaiting_approval' OR NEW.status = 'awaiting_approval')
        EXECUTE FUNCTION w8_bank_transfer_hold_guard();

      -- Released only by an executed large_payout approval for THIS transfer, two different people.
      CREATE FUNCTION w8_bank_transfer_release_four_eyes() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF NOT EXISTS (SELECT 1 FROM ops_approvals a
                        WHERE a.action = 'large_payout' AND a.params->>'bank_transfer_id' = NEW.id::text
                          AND a.status = 'executed' AND a.decided_by_id IS NOT NULL AND a.decided_by_id <> a.requested_by_id) THEN
          RAISE EXCEPTION 'held payout % can only be released by an executed four-eyes approval', NEW.public_id
            USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NULL;
      END $$;
      CREATE CONSTRAINT TRIGGER bank_transfers_release_four_eyes AFTER UPDATE ON bank_transfers
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.status = 'awaiting_approval' AND NEW.status = 'pending')
        EXECUTE FUNCTION w8_bank_transfer_release_four_eyes();
    SQL

    # ---------------------------------------------------------------- 3. merchant circuit breakers
    execute <<~SQL
      CREATE TABLE merchant_breakers (
        id                    bigserial PRIMARY KEY,
        merchant_id           bigint NOT NULL REFERENCES merchants(id),
        mode                  varchar NOT NULL,
        state                 varchar NOT NULL DEFAULT 'closed',
        reason                varchar,
        details               jsonb NOT NULL DEFAULT '{}',
        tripped_at            timestamp(6),
        cooldown_until        timestamp(6),
        probes_left           integer NOT NULL DEFAULT 0,
        trips_count           integer NOT NULL DEFAULT 0,
        window_started_at     timestamp(6),
        window_refunds        integer NOT NULL DEFAULT 0,
        window_refund_minor   bigint NOT NULL DEFAULT 0,
        refused_count         bigint NOT NULL DEFAULT 0,
        reset_by_id           bigint REFERENCES users(id),
        reset_at              timestamp(6),
        created_at            timestamp(6) NOT NULL,
        updated_at            timestamp(6) NOT NULL,
        CONSTRAINT merchant_breakers_state_valid CHECK (state IN ('closed', 'open', 'half_open')),
        CONSTRAINT merchant_breakers_open_has_cooldown CHECK (state = 'closed' OR (tripped_at IS NOT NULL AND cooldown_until IS NOT NULL))
      );
      CREATE UNIQUE INDEX index_merchant_breakers_on_merchant_mode ON merchant_breakers (merchant_id, mode);
      CREATE INDEX index_merchant_breakers_not_closed ON merchant_breakers (state) WHERE state <> 'closed';
      CREATE INDEX index_refunds_on_created_at ON refunds (created_at);
      CREATE INDEX index_disputes_on_created_at ON disputes (created_at);
    SQL

    # ---------------------------------------------------------------- 6. signed audit of every entry
    execute <<~SQL
      CREATE TABLE ledger_audit_records (
        id               bigserial PRIMARY KEY,
        journal_entry_id bigint NOT NULL REFERENCES journal_entries(id),
        mode             varchar NOT NULL,
        reference        varchar NOT NULL,
        kind             varchar NOT NULL,
        lines_digest     varchar(64) NOT NULL,
        entry_hash       varchar(64) NOT NULL,
        mac              varchar(64) NOT NULL,
        key_version      integer NOT NULL,
        backfilled       boolean NOT NULL DEFAULT false,
        txid             xid8 NOT NULL DEFAULT pg_current_xact_id(),
        created_at       timestamp(6) NOT NULL
      );
      CREATE UNIQUE INDEX index_ledger_audit_records_on_entry ON ledger_audit_records (journal_entry_id);
      CREATE INDEX index_ledger_audit_records_on_mode_txid ON ledger_audit_records (mode, txid);
      CREATE TRIGGER ledger_audit_records_append_only BEFORE UPDATE OR DELETE ON ledger_audit_records
        FOR EACH ROW EXECUTE FUNCTION ledger_forbid_change();

      CREATE TABLE ledger_audit_seals (
        id              bigserial PRIMARY KEY,
        mode            varchar NOT NULL,
        seq             bigint NOT NULL,
        txid_from       bigint NOT NULL,
        txid_to         bigint NOT NULL,
        first_record_id bigint NOT NULL REFERENCES ledger_audit_records(id),
        last_record_id  bigint NOT NULL REFERENCES ledger_audit_records(id),
        records_count   integer NOT NULL,
        prev_head       varchar(64) NOT NULL,
        head            varchar(64) NOT NULL,
        signer          varchar NOT NULL,
        key_version     integer NOT NULL,
        signature       text NOT NULL,
        created_at      timestamp(6) NOT NULL,
        CONSTRAINT ledger_audit_seals_range CHECK (txid_from < txid_to AND records_count > 0)
      );
      CREATE UNIQUE INDEX index_ledger_audit_seals_on_mode_seq ON ledger_audit_seals (mode, seq);
      CREATE TRIGGER ledger_audit_seals_append_only BEFORE UPDATE OR DELETE ON ledger_audit_seals
        FOR EACH ROW EXECUTE FUNCTION ledger_forbid_change();

      -- the audit chain head at sealing time is part of the block hash -> anchored on QasidChain
      ALTER TABLE ledger_blocks ADD COLUMN audit_seal_id bigint REFERENCES ledger_audit_seals(id);
      ALTER TABLE ledger_blocks ADD COLUMN audit_head varchar;
    SQL

    if select_value("SELECT 1 FROM pg_roles WHERE rolname = 'qasidpay_app'")
      %w[ledger_audit_records ledger_audit_seals].each do |t|
        execute "GRANT SELECT, INSERT ON #{t} TO qasidpay_app"
        execute "REVOKE UPDATE, DELETE, TRUNCATE ON #{t} FROM qasidpay_app"
        execute "GRANT USAGE, SELECT ON SEQUENCE #{t}_id_seq TO qasidpay_app"
      end
      execute "GRANT SELECT, INSERT, UPDATE ON money_out_freezes TO qasidpay_app"
      execute "REVOKE DELETE, TRUNCATE ON money_out_freezes FROM qasidpay_app"
      execute "GRANT USAGE, SELECT ON SEQUENCE money_out_freezes_id_seq TO qasidpay_app"
      execute "GRANT SELECT, INSERT, UPDATE ON merchant_breakers, ledger_monitor_states TO qasidpay_app"
      execute "GRANT USAGE, SELECT ON SEQUENCE merchant_breakers_id_seq TO qasidpay_app"
    end
  end

  def down
    execute <<~SQL
      ALTER TABLE ledger_blocks DROP COLUMN audit_seal_id, DROP COLUMN audit_head;
      DROP TABLE ledger_audit_seals; DROP TABLE ledger_audit_records;
      DROP TABLE merchant_breakers; DROP INDEX index_refunds_on_created_at; DROP INDEX index_disputes_on_created_at;
      DROP TRIGGER bank_transfers_release_four_eyes ON bank_transfers; DROP TRIGGER bank_transfers_hold_guard ON bank_transfers;
      DROP FUNCTION w8_bank_transfer_release_four_eyes(); DROP FUNCTION w8_bank_transfer_hold_guard();
      ALTER TABLE bank_transfers DROP CONSTRAINT bank_transfers_held_never_sent;
      DROP TABLE ledger_monitor_states; DROP TABLE money_out_freezes;
      DROP FUNCTION w8_money_out_freeze_four_eyes(); DROP FUNCTION w8_money_out_freeze_guard();
      DROP INDEX index_ops_approvals_one_per_held_payout; DROP INDEX index_ops_approvals_pending_expiry;
      ALTER TABLE ops_approvals DROP CONSTRAINT ops_approvals_action_valid;
      ALTER TABLE ops_approvals ADD CONSTRAINT ops_approvals_action_valid CHECK (action IN ('ledger_reversal', 'settlement_rerun', 'kyc_tier_change'));
    SQL
    remove_column :bank_transfers, :on_demand
  end
end
