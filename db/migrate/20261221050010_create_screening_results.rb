# W8 layers: sanctions / PEP screening decisions (app/services/sanctions_screening.rb).
# One row per screening that was made (registration, KYC, payee, merchant, rescreen) - the
# evidence an examiner asks for: which list version, which entry, what score, what decision.
# Append-only (same trigger as the ledger + audit log); the screened name is stored
# encrypted (Active Record encryption), lookups use a keyed digest, never the plain name.
class CreateScreeningResults < ActiveRecord::Migration[8.1]
  def up
    execute <<~SQL
      CREATE TABLE screening_results (
        id            bigserial PRIMARY KEY,
        public_id     varchar NOT NULL,
        context       varchar NOT NULL,
        decision      varchar NOT NULL,
        score_milli   integer NOT NULL DEFAULT 0,
        list_version  varchar NOT NULL,
        list_name     varchar,
        entry_uid     varchar,
        pep           boolean NOT NULL DEFAULT false,
        query_name    text,
        query_digest  varchar,
        user_id       bigint REFERENCES users(id),
        merchant_id   bigint REFERENCES merchants(id),
        subject_type  varchar,
        subject_id    bigint,
        risk_alert_id bigint REFERENCES risk_alerts(id),
        created_at    timestamp(6) NOT NULL,
        CONSTRAINT screening_results_decision_valid CHECK (decision IN ('clear', 'review', 'block')),
        CONSTRAINT screening_results_context_valid CHECK (context IN ('registration', 'kyc', 'beneficiary', 'merchant', 'connected_account', 'rescreen', 'rescreen_run'))
      );
      CREATE UNIQUE INDEX index_screening_results_on_public_id ON screening_results (public_id);
      CREATE INDEX index_screening_results_on_user_id ON screening_results (user_id) WHERE user_id IS NOT NULL;
      CREATE INDEX index_screening_results_on_merchant_id ON screening_results (merchant_id) WHERE merchant_id IS NOT NULL;
      CREATE INDEX index_screening_results_on_decision_created ON screening_results (decision, created_at) WHERE decision <> 'clear';
      CREATE INDEX index_screening_results_on_context_version ON screening_results (context, list_version);
      CREATE TRIGGER screening_results_append_only BEFORE UPDATE OR DELETE ON screening_results
        FOR EACH ROW EXECUTE FUNCTION ledger_forbid_change();
    SQL
    if select_value("SELECT 1 FROM pg_roles WHERE rolname = 'qasidpay_app'")
      execute "GRANT SELECT, INSERT ON screening_results TO qasidpay_app"
      execute "REVOKE UPDATE, DELETE, TRUNCATE ON screening_results FROM qasidpay_app"
      execute "GRANT USAGE, SELECT ON SEQUENCE screening_results_id_seq TO qasidpay_app"
    end
  end

  def down
    execute "DROP TABLE screening_results"
  end
end
