# W1 security upgrade: passkeys, devices + session controls, step-up grants,
# key rotation (API keys, webhook secrets), card PAN envelope encryption,
# reprocessable bank inbox, maker-checker approvals, CSP violation reports.
class CreateSecurityUpgrade < ActiveRecord::Migration[8.1]
  def change
    # ---- Passkeys (WebAuthn) ----
    add_column :users, :webauthn_id, :string            # opaque user handle (never the email/id)
    add_index :users, :webauthn_id, unique: true

    create_table :webauthn_credentials do |t|
      t.references :user, null: false, foreign_key: true
      t.string  :external_id, null: false               # credential id, base64url
      t.text    :public_key, null: false                # COSE key, base64url
      t.bigint  :sign_count, null: false, default: 0
      t.string  :nickname, null: false
      t.string  :aaguid
      t.jsonb   :transports, null: false, default: []
      t.boolean :backup_eligible, null: false, default: false   # synced passkey?
      t.datetime :last_used_at
      t.timestamps
    end
    add_index :webauthn_credentials, :external_id, unique: true

    # ---- Devices + sessions ----
    create_table :devices do |t|
      t.references :user, null: false, foreign_key: true
      t.string :token_digest, null: false               # sha256 of the long-lived device cookie
      t.string :label, null: false                      # "Chrome on macOS"
      t.string :last_ip
      t.datetime :last_seen_at
      t.timestamps
    end
    add_index :devices, :token_digest, unique: true

    add_reference :sessions, :device, foreign_key: { on_delete: :nullify }
    add_column :sessions, :auth_method, :string, null: false, default: "password"   # password | password+totp | passkey | api
    add_column :sessions, :new_device, :boolean, null: false, default: false
    # one-time step-up grant, bound to the exact action (digest of amount + payee + purpose)
    add_column :sessions, :step_up_digest, :string
    add_column :sessions, :step_up_expires_at, :datetime
    add_column :sessions, :step_up_challenge, :string        # server-side, single-use WebAuthn challenge

    # ---- Key rotation ----
    add_column :api_keys, :expires_at, :datetime                       # set on roll: old key dies after N hours
    add_reference :api_keys, :rolled_to, foreign_key: { to_table: :api_keys }
    add_column :webhook_endpoints, :previous_secret, :text             # encrypted; signed with both until...
    add_column :webhook_endpoints, :previous_secret_expires_at, :datetime
    add_column :webhook_endpoints, :disabled_reason, :string

    # ---- Card PAN: envelope encryption (vault transit wraps a per-card data key) ----
    rename_column :cards, :pan, :pan_legacy                            # old AR-encrypted column, emptied by a rake task
    change_column_null :cards, :pan_legacy, true
    add_column :cards, :pan_ciphertext, :text                          # AES-256-GCM(iv|tag|ct) under the data key
    add_column :cards, :pan_wrapped_key, :text                         # "vault:vN:..." data key wrapped by the KEK

    # ---- Bank inbox: durable first, processed (and re-processed) separately ----
    add_column :inbound_webhooks, :attempts, :integer, null: false, default: 0
    add_column :inbound_webhooks, :last_error, :string
    add_index :inbound_webhooks, :created_at, where: "processed_at IS NULL", name: "index_inbound_webhooks_unprocessed"

    add_index :settlement_batches, :updated_at, where: "status = 'paying'", name: "index_settlement_batches_paying"

    # ---- Maker-checker for dangerous ops actions ----
    create_table :ops_approvals do |t|
      t.string :public_id, null: false
      t.string :action, null: false                     # ledger_reversal | settlement_rerun | kyc_tier_change
      t.jsonb  :params, null: false, default: {}
      t.text   :reason, null: false
      t.string :status, null: false, default: "pending" # pending | executed | rejected | failed | expired
      t.references :requested_by, null: false, foreign_key: { to_table: :users }
      t.references :decided_by, foreign_key: { to_table: :users }
      t.jsonb  :result, null: false, default: {}
      t.datetime :decided_at
      t.datetime :expires_at, null: false
      t.timestamps
    end
    add_index :ops_approvals, :public_id, unique: true
    add_index :ops_approvals, :status
    # four-eyes enforced by the database too, not only by Ruby
    add_check_constraint :ops_approvals, "decided_by_id IS NULL OR decided_by_id <> requested_by_id", name: "ops_approvals_four_eyes"
    add_check_constraint :ops_approvals, "action IN ('ledger_reversal','settlement_rerun','kyc_tier_change')", name: "ops_approvals_action_valid"
    add_check_constraint :ops_approvals, "status IN ('pending','executed','rejected','failed','expired')", name: "ops_approvals_status_valid"

    # ---- CSP violation reports (report-to / report-uri) ----
    create_table :csp_reports do |t|
      t.string :document_uri
      t.string :violated_directive
      t.string :blocked_uri
      t.string :source_file
      t.integer :line_number
      t.string :disposition
      t.string :user_agent
      t.jsonb  :raw, null: false, default: {}
      t.datetime :created_at, null: false
    end
    add_index :csp_reports, :created_at
  end
end
