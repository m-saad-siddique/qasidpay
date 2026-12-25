# W12 mobile app backend (mobile/docs/PROTOCOL.md):
#   mobile_devices        one row per enrolled app install (hardware-backed public keys, attestation, risk)
#   mobile_refresh_tokens rotating refresh tokens, grouped in a family per device (reuse => family revoked)
#   mobile_nonces         replay cache for signed requests (PK (device, nonce): INSERT .. ON CONFLICT is the check)
#   mobile_enrollments    single-use enrollment tokens from password/passkey sign-in
#   mobile_push_messages  sandbox push inbox / real push delivery log (one per device x notification)
#   mobile_push_cursors   where the push sweep stopped (no backfill of old notifications)
#   kyc_applications      + biometric verification (NADRA BVS) result: hashes + verdicts only, never images
class CreateW12Mobile < ActiveRecord::Migration[8.1]
  def change
    create_table :mobile_devices do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :user, null: false, foreign_key: true, index: false
      t.string :platform, null: false
      t.string :model
      t.string :os_version
      t.string :app_version
      t.string :label, null: false
      t.text :device_public_key, null: false
      t.text :presence_public_key, null: false
      t.string :device_key_digest, null: false, index: { unique: true }   # one hardware key = one device row
      t.string :security_level, null: false, default: "unknown"
      t.string :attestation_verdict, null: false, default: "unverified"
      t.jsonb :attestation, null: false, default: {}
      t.string :risk_level, null: false, default: "low"
      t.jsonb :signals, null: false, default: {}
      t.string :status, null: false, default: "active"
      t.datetime :revoked_at
      t.string :revoked_reason
      t.string :token_family, null: false
      t.datetime :cooling_off_until
      t.string :push_provider
      t.text :push_token
      t.string :app_attest_key_id
      t.bigint :app_attest_counter
      t.datetime :attested_at
      t.datetime :last_seen_at
      t.string :last_ip
      t.timestamps
    end
    add_index :mobile_devices, %i[user_id status]
    add_check_constraint :mobile_devices, "status IN ('active','revoked')", name: "mobile_devices_status"
    add_check_constraint :mobile_devices, "platform IN ('android','ios')", name: "mobile_devices_platform"
    add_check_constraint :mobile_devices, "risk_level IN ('low','medium','high')", name: "mobile_devices_risk"
    add_check_constraint :mobile_devices, "status <> 'revoked' OR revoked_at IS NOT NULL", name: "mobile_devices_revoked_at"

    create_table :mobile_refresh_tokens do |t|
      t.references :mobile_device, null: false, foreign_key: true
      t.string :family, null: false, index: true
      t.string :digest, null: false, index: { unique: true }
      t.datetime :expires_at, null: false
      t.datetime :absolute_expires_at, null: false
      t.datetime :used_at
      t.datetime :revoked_at
      t.bigint :replaced_by_id
      t.datetime :created_at, null: false
    end

    create_table :mobile_nonces, primary_key: %i[mobile_device_id nonce] do |t|
      t.bigint :mobile_device_id, null: false
      t.string :nonce, null: false
      t.datetime :created_at, null: false, index: true
    end

    create_table :mobile_enrollments do |t|
      t.references :user, null: false, foreign_key: true
      t.string :token_digest, null: false, index: { unique: true }
      t.string :challenge, null: false, index: { unique: true }
      t.string :auth_method, null: false
      t.boolean :second_factor, null: false, default: false
      t.datetime :expires_at, null: false
      t.datetime :used_at
      t.string :ip
      t.datetime :created_at, null: false
    end

    create_table :mobile_push_messages do |t|
      t.references :mobile_device, null: false, foreign_key: true, index: false
      t.references :notification, null: false, foreign_key: { on_delete: :cascade }
      t.string :provider, null: false
      t.string :status, null: false, default: "queued"
      t.datetime :delivered_at
      t.string :error
      t.datetime :created_at, null: false
    end
    add_index :mobile_push_messages, %i[mobile_device_id notification_id], unique: true, name: "index_mobile_push_once"
    add_index :mobile_push_messages, %i[mobile_device_id id], where: "delivered_at IS NULL", name: "index_mobile_push_undelivered"

    create_table :mobile_push_cursors, id: false do |t|
      t.string :name, null: false, primary_key: true
      t.bigint :last_id, null: false, default: 0
      t.datetime :updated_at, null: false
    end
    reversible do |dir|
      dir.up { execute "INSERT INTO mobile_push_cursors (name, last_id, updated_at) SELECT 'notifications', COALESCE(MAX(id), 0), now() FROM notifications" }
    end

    change_table :kyc_applications, bulk: true do |t|
      t.string :bvs_status
      t.integer :bvs_score
      t.string :bvs_ref
      t.integer :liveness_score
      t.string :selfie_sha256
      t.string :document_sha256
      t.datetime :bvs_checked_at
    end
  end
end
