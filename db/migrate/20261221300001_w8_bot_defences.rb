# W8 bots: defences against automated attackers (docs/upgrade/W8-parts/bots.md).
#
#   api_keys.signing_secret / require_signature   per-key HMAC request signing (opt-in per key)
#   merchants.require_signed_requests              ... then enforced for every key of the merchant
#   bot_nonces                                     single-use ids: request-signature nonces (DB fallback when
#                                                  Redis is down / absent) and spent proof-of-work challenges
#   sessions.bot_risk                              0-100 risk of the sign-in that created the session
#   flow_stats / flow_cursors                      EWMA state for money-flow anomaly detection
#   honeytokens                                    planted fake keys / logins / payees / card numbers
#   canary_accounts / canary_hits                  ledger accounts nobody may post to; a statement-level
#                                                  trigger on postings records every hit (cannot be skipped
#                                                  by app code), ops acknowledge them, the verifier checks
class W8BotDefences < ActiveRecord::Migration[8.1]
  def up
    add_column :api_keys, :signing_secret, :text
    add_column :api_keys, :require_signature, :boolean, null: false, default: false
    add_column :merchants, :require_signed_requests, :boolean, null: false, default: false
    add_column :sessions, :bot_risk, :integer, null: false, default: 0

    create_table :bot_nonces do |t|
      t.string :scope, null: false
      t.string :nonce, null: false
      t.datetime :expires_at, null: false
      t.datetime :created_at, null: false, default: -> { "CURRENT_TIMESTAMP" }
    end
    add_index :bot_nonces, %i[scope nonce], unique: true
    add_index :bot_nonces, :expires_at

    create_table :flow_stats do |t|
      t.string :subject_type, null: false     # user | merchant
      t.bigint :subject_id, null: false
      t.string :metric, null: false           # amount (minor units) | count_10m
      t.float :mean, null: false, default: 0  # statistics, not money: floats are fine here (never posted)
      t.float :var, null: false, default: 0
      t.integer :n, null: false, default: 0
      t.bigint :bucket                        # count metrics: the open 10-minute bucket
      t.integer :bucket_count, null: false, default: 0
      t.timestamps
    end
    add_index :flow_stats, %i[subject_type subject_id metric], unique: true

    create_table :flow_cursors, id: false do |t|
      t.string :name, null: false, primary_key: true
      t.bigint :last_id, null: false, default: 0
      t.datetime :updated_at, null: false, default: -> { "CURRENT_TIMESTAMP" }
    end

    create_table :honeytokens do |t|
      t.string :kind, null: false             # api_key | login | payee | card | signing_secret
      t.string :label, null: false            # where it is planted (docs page, .env.example, decoy account ...)
      t.string :token_digest, null: false     # SHA-256 of the raw bait (never the raw value)
      t.references :user, foreign_key: true   # decoy accounts
      t.integer :hits_count, null: false, default: 0
      t.datetime :last_hit_at
      t.string :last_hit_ip
      t.timestamps
    end
    add_index :honeytokens, %i[kind token_digest], unique: true

    create_table :canary_accounts do |t|
      t.references :account, null: false, foreign_key: true, index: { unique: true }
      t.string :label, null: false
      t.datetime :created_at, null: false, default: -> { "CURRENT_TIMESTAMP" }
    end

    create_table :canary_hits do |t|
      t.references :account, null: false, foreign_key: true
      t.bigint :posting_id, null: false
      t.bigint :journal_entry_id, null: false
      t.datetime :alerted_at
      t.datetime :acknowledged_at
      t.bigint :acknowledged_by_id
      t.string :note
      t.datetime :created_at, null: false, default: -> { "CURRENT_TIMESTAMP" }
    end
    add_index :canary_hits, :posting_id, unique: true
    add_index :canary_hits, :alerted_at, where: "alerted_at IS NULL", name: "index_canary_hits_unalerted"

    execute <<~SQL
      -- One join per INSERT statement (transition table), not a lookup per row: a Ledger.post!
      -- writes its postings with one INSERT, so the hot path pays one tiny index probe.
      CREATE FUNCTION w8_canary_postings() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        INSERT INTO canary_hits (account_id, posting_id, journal_entry_id, created_at)
        SELECT n.account_id, n.id, n.journal_entry_id, now()
          FROM new_postings n JOIN canary_accounts c ON c.account_id = n.account_id;
        RETURN NULL;
      END $$;
      CREATE TRIGGER postings_canary AFTER INSERT ON postings
        REFERENCING NEW TABLE AS new_postings FOR EACH STATEMENT EXECUTE FUNCTION w8_canary_postings();

      -- Hits are evidence: never deleted; only the alert/ack columns may change.
      CREATE FUNCTION w8_canary_hits_guard() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'canary_hits are append-only'; END IF;
        IF NEW.account_id <> OLD.account_id OR NEW.posting_id <> OLD.posting_id OR NEW.journal_entry_id <> OLD.journal_entry_id
           OR NEW.created_at <> OLD.created_at THEN
          RAISE EXCEPTION 'canary_hits: only alerted_at / acknowledged_* / note may change';
        END IF;
        RETURN NEW;
      END $$;
      CREATE TRIGGER canary_hits_guard BEFORE UPDATE OR DELETE ON canary_hits
        FOR EACH ROW EXECUTE FUNCTION w8_canary_hits_guard();
    SQL
  end

  def down
    execute "DROP TRIGGER IF EXISTS postings_canary ON postings; DROP FUNCTION IF EXISTS w8_canary_postings();"
    execute "DROP TRIGGER IF EXISTS canary_hits_guard ON canary_hits; DROP FUNCTION IF EXISTS w8_canary_hits_guard();"
    drop_table :canary_hits
    drop_table :canary_accounts
    drop_table :honeytokens
    drop_table :flow_cursors
    drop_table :flow_stats
    drop_table :bot_nonces
    remove_column :sessions, :bot_risk
    remove_column :merchants, :require_signed_requests
    remove_column :api_keys, :require_signature
    remove_column :api_keys, :signing_secret
  end
end
