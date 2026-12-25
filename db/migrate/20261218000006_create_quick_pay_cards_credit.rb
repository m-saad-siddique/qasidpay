# Quick pay (handles + QR), payment requests, virtual debit cards, credit line.
class CreateQuickPayCardsCredit < ActiveRecord::Migration[8.1]
  def change
    add_column :users, :handle, :citext
    add_index :users, :handle, unique: true
    reversible do |dir|
      dir.up do   # give existing users a handle: first name + id (unique by construction)
        execute "UPDATE users SET handle = lower(regexp_replace(split_part(full_name, ' ', 1), '[^a-zA-Z]', '', 'g')) || id WHERE handle IS NULL"
      end
    end

    # "equity" = the company's own money (used to fund credit lines).
    remove_check_constraint :accounts, name: "accounts_kind_valid"
    add_check_constraint :accounts, "kind IN ('asset','liability','revenue','equity')", name: "accounts_kind_valid"

    create_table :payment_requests do |t|
      t.string :token, null: false                     # unguessable, used in the link/QR
      t.string :mode, null: false
      t.references :requester, null: false, foreign_key: { to_table: :users }
      t.references :payer, foreign_key: { to_table: :users }   # optional: anyone with the link can pay
      t.bigint :amount_minor, null: false
      t.string :note
      t.string :status, null: false, default: "open"   # open | paid | declined | expired
      t.references :transfer, foreign_key: true
      t.datetime :expires_at, null: false
      t.timestamps
    end
    add_index :payment_requests, :token, unique: true
    add_check_constraint :payment_requests, "amount_minor > 0", name: "preq_positive"

    # Virtual debit card. The full PAN is encrypted; CVV is never stored at all
    # (it is derived on demand and rotates hourly - "dynamic CVV").
    create_table :cards do |t|
      t.references :user, null: false, foreign_key: true
      t.string :mode, null: false
      t.text   :pan, null: false                        # encrypted
      t.string :last4, null: false
      t.integer :exp_month, null: false
      t.integer :exp_year, null: false
      t.string :status, null: false, default: "active" # active | frozen | closed
      t.bigint :per_txn_limit_minor, null: false, default: 50_000_00
      t.boolean :online_enabled, null: false, default: true
      t.timestamps
    end
    add_index :cards, [:user_id, :mode], unique: true, where: "status <> 'closed'"

    # Card payments are two-step: AUTHORIZE (hold money) then CAPTURE (take it) or VOID.
    create_table :card_authorizations do |t|
      t.string :public_id, null: false
      t.references :card, null: false, foreign_key: true
      t.string :merchant_name, null: false
      t.string :mcc, null: false, default: "5999"       # merchant category code
      t.bigint :amount_minor, null: false
      t.bigint :captured_minor, null: false, default: 0
      t.string :status, null: false                     # held | captured | voided | declined | expired
      t.string :decline_reason
      t.references :hold_entry, foreign_key: { to_table: :journal_entries }
      t.references :final_entry, foreign_key: { to_table: :journal_entries }
      t.datetime :expires_at
      t.timestamps
    end
    add_index :card_authorizations, :public_id, unique: true
    add_check_constraint :card_authorizations, "captured_minor <= amount_minor", name: "auth_capture_cap"

    create_table :credit_lines do |t|
      t.references :user, null: false, foreign_key: true
      t.string :mode, null: false
      t.bigint :limit_minor, null: false
      t.string :status, null: false, default: "active"
      t.timestamps
    end
    add_index :credit_lines, [:user_id, :mode], unique: true
  end
end
