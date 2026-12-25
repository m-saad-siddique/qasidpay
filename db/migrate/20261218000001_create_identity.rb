# Identity: users, sessions, merchants, API keys.
# PII (CNIC, TOTP secret) is encrypted at the application layer with
# Active Record Encryption, so a DB dump alone does not leak it.
class CreateIdentity < ActiveRecord::Migration[8.1]
  def change
    enable_extension "citext" unless extension_enabled?("citext")

    create_table :users do |t|
      t.citext  :email_address, null: false
      t.string  :password_digest, null: false
      t.string  :full_name, null: false
      t.string  :phone
      t.string  :role, null: false, default: "customer"     # customer | merchant | ops
      t.integer :kyc_tier, null: false, default: 1           # 0 blocked, 1 basic, 2 full
      t.text    :cnic                                        # encrypted (deterministic)
      t.text    :totp_secret                                 # encrypted
      t.boolean :totp_enabled, null: false, default: false
      t.bigint  :last_totp_step                              # blocks code replay
      t.integer :failed_logins, null: false, default: 0
      t.datetime :locked_until
      t.timestamps
    end
    add_index :users, :email_address, unique: true
    add_index :users, :cnic, unique: true
    add_check_constraint :users, "role IN ('customer','merchant','ops')", name: "users_role_valid"
    add_check_constraint :users, "kyc_tier BETWEEN 0 AND 2", name: "users_kyc_tier_valid"

    create_table :sessions do |t|
      t.references :user, null: false, foreign_key: true
      t.string :ip_address
      t.string :user_agent
      t.boolean :second_factor_passed, null: false, default: false
      t.datetime :last_seen_at
      t.timestamps
    end

    create_table :merchants do |t|
      t.references :user, null: false, foreign_key: true
      t.string  :name, null: false
      t.string  :public_id, null: false
      t.integer :fee_bps, null: false, default: 250          # 2.50%
      t.string  :status, null: false, default: "active"
      t.string  :settlement_iban                             # where payouts go (sandbox)
      t.timestamps
    end
    add_index :merchants, :public_id, unique: true
    add_check_constraint :merchants, "fee_bps BETWEEN 0 AND 1000", name: "merchants_fee_sane"

    # Only a SHA-256 digest of the secret is stored. The full key is shown once.
    create_table :api_keys do |t|
      t.references :merchant, null: false, foreign_key: true
      t.string :mode, null: false                            # test | live
      t.string :prefix, null: false                          # sk_test_ab12 (for display)
      t.string :token_digest, null: false
      t.datetime :last_used_at
      t.datetime :revoked_at
      t.timestamps
    end
    add_index :api_keys, :token_digest, unique: true
    add_check_constraint :api_keys, "mode IN ('test','live')", name: "api_keys_mode_valid"
  end
end
