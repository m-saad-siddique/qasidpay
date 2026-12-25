# W4: the advanced financial system - gateway (links, auth/capture, disputes, connect,
# subscriptions, invoices, payouts/reserves, test clocks) + wallet (multi-currency/FX,
# Raast beneficiaries + standing orders, bills, split bills, pots, budgets,
# notifications, KYC upgrades, card controls/3DS) + risk cases.
#
# Every race that matters also has a DATABASE guard, not just a Ruby check:
#   payment_links.uses_count <= max_uses        (two buyers, one single-use link)
#   one open dispute per payment                (double "dispute" click)
#   one invoice per subscription period         (two billing workers)
#   one run per standing order per date         (job retried)
#   fx_quotes used once                         (status + journal entry unique)
class CreateW4Features < ActiveRecord::Migration[8.1]
  def change
    # ---------- 1. payment links ----------
    create_table :payment_links do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :merchant, null: false, foreign_key: true
      t.string :mode, null: false
      t.bigint :amount_minor                       # nil = customer chooses (open amount)
      t.bigint :min_amount_minor, null: false, default: 100
      t.bigint :max_amount_minor, null: false, default: 100_000_000
      t.string :currency, null: false, default: "PKR"
      t.string :description
      t.integer :max_uses                          # 1 = single-use
      t.integer :uses_count, null: false, default: 0
      t.string :capture_method, null: false, default: "automatic"
      t.datetime :expires_at
      t.string :status, null: false, default: "active"
      t.timestamps
      t.check_constraint "max_uses IS NULL OR uses_count <= max_uses", name: "plink_uses_cap"
      t.check_constraint "amount_minor IS NULL OR amount_minor >= 100", name: "plink_amount_min"
      t.check_constraint "status IN ('active','inactive','completed','expired')", name: "plink_status_valid"
    end

    # ---------- 2/4/5. payment intent: capture, connect, subscriptions, cards ----------
    change_table :payment_intents do |t|
      t.references :payment_link, foreign_key: true
      t.string :capture_method, null: false, default: "automatic"
      t.bigint :amount_authorized_minor
      t.bigint :amount_capturable_minor, null: false, default: 0
      t.datetime :capture_before
      t.datetime :captured_at
      t.bigint :hold_entry_id
      t.bigint :application_fee_minor, null: false, default: 0
      t.references :transfer_destination, foreign_key: { to_table: :merchants }
      t.string :payment_method, null: false, default: "wallet"
      t.references :card, foreign_key: true
      t.references :invoice                        # FK added below (table created later)
      t.string :customer_email
    end
    remove_check_constraint :payment_intents, name: "pi_status_valid"
    add_check_constraint :payment_intents,
      "status IN ('requires_payment','requires_action','requires_capture','processing','succeeded','failed','canceled','refunded','partially_refunded')",
      name: "pi_status_valid"
    add_check_constraint :payment_intents, "capture_method IN ('automatic','manual')", name: "pi_capture_method_valid"
    add_check_constraint :payment_intents, "application_fee_minor >= 0 AND application_fee_minor <= amount_minor", name: "pi_app_fee_cap"
    add_index :payment_intents, :capture_before, where: "status = 'requires_capture'", name: "index_pi_capture_due"

    change_table :refunds do |t|
      t.string :reason, null: false, default: "requested_by_customer"
      t.string :note
    end

    # ---------- 3. disputes ----------
    create_table :disputes do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :payment_intent, null: false, foreign_key: true
      t.references :merchant, null: false, foreign_key: true
      t.references :customer, foreign_key: { to_table: :users }
      t.string :mode, null: false
      t.bigint :amount_minor, null: false
      t.bigint :fee_minor, null: false, default: 0
      t.string :reason, null: false
      t.string :status, null: false, default: "needs_response"
      t.string :opened_by, null: false, default: "customer"
      t.jsonb :evidence, null: false, default: {}
      t.datetime :evidence_due_by, null: false
      t.datetime :submitted_at
      t.datetime :closed_at
      t.bigint :hold_entry_id
      t.bigint :close_entry_id
      t.timestamps
      t.check_constraint "amount_minor > 0", name: "dispute_positive"
      t.check_constraint "status IN ('needs_response','under_review','won','lost')", name: "dispute_status_valid"
    end
    add_index :disputes, :payment_intent_id, unique: true, where: "status IN ('needs_response','under_review')", name: "index_disputes_one_open"

    # ---------- 4/6/15. merchants: platform, payouts, reserves, risk ----------
    change_column_null :merchants, :user_id, true
    change_table :merchants do |t|
      t.references :platform, foreign_key: { to_table: :merchants }
      t.string :mcc, null: false, default: "5999"
      t.string :payout_schedule, null: false, default: "daily"
      t.integer :payout_weekday, null: false, default: 5
      t.integer :reserve_bps, null: false, default: 0
      t.integer :reserve_days, null: false, default: 0
      t.integer :risk_score, null: false, default: 0
      t.string :email
      t.datetime :frozen_at
    end
    add_check_constraint :merchants, "user_id IS NOT NULL OR platform_id IS NOT NULL", name: "merchant_owner_or_platform"
    add_check_constraint :merchants, "payout_schedule IN ('daily','weekly','manual')", name: "merchant_payout_schedule_valid"
    add_check_constraint :merchants, "reserve_bps BETWEEN 0 AND 5000", name: "merchant_reserve_sane"

    create_table :connect_transfers do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :platform, null: false, foreign_key: { to_table: :merchants }
      t.references :destination, null: false, foreign_key: { to_table: :merchants }
      t.references :payment_intent, foreign_key: true, index: { unique: true }
      t.string :mode, null: false
      t.bigint :amount_minor, null: false
      t.bigint :reversed_minor, null: false, default: 0
      t.string :description
      t.bigint :journal_entry_id
      t.timestamps
      t.check_constraint "amount_minor > 0 AND reversed_minor <= amount_minor", name: "ctr_amounts"
    end

    # ---------- 5. plans, mandates, test clocks, subscriptions, invoices ----------
    create_table :plans do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :merchant, null: false, foreign_key: true
      t.string :mode, null: false
      t.string :name, null: false
      t.bigint :amount_minor, null: false
      t.string :interval, null: false, default: "month"
      t.integer :interval_count, null: false, default: 1
      t.integer :trial_days, null: false, default: 0
      t.boolean :active, null: false, default: true
      t.timestamps
      t.check_constraint "amount_minor >= 100", name: "plan_amount_min"
      t.check_constraint "interval IN ('day','week','month','year')", name: "plan_interval_valid"
    end

    create_table :mandates do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :user, null: false, foreign_key: true
      t.references :merchant, null: false, foreign_key: true
      t.string :mode, null: false
      t.bigint :max_amount_minor, null: false
      t.string :status, null: false, default: "active"
      t.string :consent_text, null: false
      t.datetime :consented_at, null: false
      t.string :consent_ip
      t.datetime :revoked_at
      t.timestamps
    end
    add_index :mandates, %i[user_id merchant_id mode], unique: true, where: "status = 'active'", name: "index_mandates_one_active"

    create_table :test_clocks do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :merchant, null: false, foreign_key: true
      t.string :name
      t.datetime :frozen_time, null: false
      t.timestamps
    end

    create_table :subscriptions do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :merchant, null: false, foreign_key: true
      t.references :plan, null: false, foreign_key: true
      t.references :user, null: false, foreign_key: true
      t.references :mandate, null: false, foreign_key: true
      t.references :test_clock, foreign_key: true
      t.string :mode, null: false
      t.string :status, null: false, default: "active"
      t.datetime :current_period_start, null: false
      t.datetime :current_period_end, null: false
      t.datetime :trial_end
      t.boolean :cancel_at_period_end, null: false, default: false
      t.datetime :canceled_at
      t.datetime :paused_at
      t.integer :failed_attempts, null: false, default: 0
      t.datetime :next_retry_at
      t.timestamps
      t.check_constraint "status IN ('trialing','active','past_due','paused','canceled','unpaid')", name: "sub_status_valid"
    end

    create_table :invoices do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.string :token, null: false, index: { unique: true }
      t.string :number, null: false
      t.references :merchant, null: false, foreign_key: true
      t.references :user, foreign_key: true
      t.references :subscription, foreign_key: true
      t.references :payment_intent, foreign_key: true
      t.string :mode, null: false
      t.string :customer_name
      t.string :customer_email
      t.bigint :amount_minor, null: false
      t.jsonb :line_items, null: false, default: []
      t.string :memo
      t.string :status, null: false, default: "open"
      t.date :due_date, null: false
      t.datetime :period_start
      t.datetime :period_end
      t.datetime :paid_at
      t.integer :attempt_count, null: false, default: 0
      t.integer :reminders_sent, null: false, default: 0
      t.datetime :last_reminder_at
      t.timestamps
      t.check_constraint "amount_minor >= 100", name: "invoice_amount_min"
      t.check_constraint "status IN ('draft','open','paid','void','uncollectible')", name: "invoice_status_valid"
    end
    add_index :invoices, %i[subscription_id period_start], unique: true, where: "subscription_id IS NOT NULL", name: "index_invoices_one_per_period"
    add_index :invoices, %i[merchant_id number], unique: true
    add_foreign_key :payment_intents, :invoices

    # ---------- 6. payouts (bank_transfers gets a kind + fee) ----------
    change_table :bank_transfers do |t|
      t.string :kind, null: false, default: "withdrawal"
      t.bigint :fee_minor, null: false, default: 0
      t.string :rail
      t.references :beneficiary
    end

    # ---------- 9. FX quotes ----------
    create_table :fx_quotes do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :user, null: false, foreign_key: true
      t.references :recipient, foreign_key: { to_table: :users }
      t.string :mode, null: false
      t.string :sell_currency, null: false
      t.string :buy_currency, null: false
      t.bigint :sell_minor, null: false
      t.bigint :buy_minor, null: false
      t.bigint :cover_minor, null: false             # sell amount at mid rate (what the treasury really converts)
      t.bigint :spread_minor, null: false            # our FX revenue, in the sell currency
      t.string :rate, null: false                    # customer rate, decimal string (display / audit only)
      t.string :mid_rate, null: false
      t.integer :spread_bps, null: false
      t.datetime :expires_at, null: false
      t.string :status, null: false, default: "open"
      t.datetime :used_at
      t.bigint :journal_entry_id
      t.timestamps
      t.check_constraint "sell_minor > 0 AND buy_minor > 0 AND spread_minor >= 0 AND cover_minor + spread_minor = sell_minor", name: "fxq_amounts"
      t.check_constraint "status IN ('open','used','expired')", name: "fxq_status_valid"
    end

    # ---------- 10. beneficiaries + standing orders ----------
    create_table :beneficiaries do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :user, null: false, foreign_key: true
      t.string :nickname, null: false
      t.string :kind, null: false, default: "iban"   # iban | alias (Raast ID = mobile number)
      t.text :iban                                    # encrypted (model)
      t.string :raast_alias
      t.string :iban_masked, null: false
      t.string :bank_name
      t.string :account_title
      t.datetime :verified_at
      t.timestamps
    end

    create_table :scheduled_transfers do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :user, null: false, foreign_key: true
      t.references :beneficiary, foreign_key: true
      t.references :recipient, foreign_key: { to_table: :users }
      t.string :mode, null: false
      t.bigint :amount_minor, null: false
      t.string :frequency, null: false, default: "once"
      t.date :next_run_on, null: false
      t.date :end_on
      t.string :status, null: false, default: "active"
      t.integer :runs_count, null: false, default: 0
      t.string :last_error
      t.string :note
      t.timestamps
      t.check_constraint "amount_minor >= 100", name: "so_amount_min"
      t.check_constraint "frequency IN ('once','daily','weekly','monthly')", name: "so_frequency_valid"
      t.check_constraint "(beneficiary_id IS NULL) <> (recipient_id IS NULL)", name: "so_one_target"
    end

    create_table :scheduled_transfer_runs do |t|
      t.references :scheduled_transfer, null: false, foreign_key: true
      t.date :run_on, null: false
      t.string :status, null: false
      t.string :result_ref
      t.string :error
      t.timestamps
    end
    add_index :scheduled_transfer_runs, %i[scheduled_transfer_id run_on], unique: true, name: "index_so_runs_once_per_day"

    # ---------- 11. bills / mobile top-ups ----------
    create_table :bill_payments do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :user, null: false, foreign_key: true
      t.references :bank_transfer, foreign_key: true
      t.string :mode, null: false
      t.string :biller_code, null: false
      t.string :biller_name, null: false
      t.string :category, null: false
      t.string :consumer_number, null: false
      t.string :customer_name
      t.bigint :amount_minor, null: false
      t.string :status, null: false, default: "processing"
      t.string :receipt_no
      t.timestamps
    end

    # ---------- 12. split bills, pots ----------
    create_table :split_bills do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :creator, null: false, foreign_key: { to_table: :users }
      t.string :mode, null: false
      t.bigint :total_minor, null: false
      t.string :note
      t.timestamps
    end
    add_reference :payment_requests, :split_bill, foreign_key: true

    create_table :pots do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :user, null: false, foreign_key: true
      t.string :mode, null: false
      t.string :name, null: false
      t.bigint :goal_minor
      t.date :locked_until
      t.boolean :round_up, null: false, default: false
      t.string :status, null: false, default: "active"
      t.timestamps
    end

    # ---------- 13. budgets, notifications, KYC ----------
    create_table :budgets do |t|
      t.references :user, null: false, foreign_key: true
      t.string :mode, null: false
      t.string :category, null: false
      t.bigint :limit_minor, null: false
      t.integer :alerted_level, null: false, default: 0      # 0, 80, 100 (percent) for alerted_month
      t.string :alerted_month
      t.timestamps
    end
    add_index :budgets, %i[user_id mode category], unique: true

    create_table :notifications do |t|
      t.references :user, null: false, foreign_key: true, index: false
      t.string :kind, null: false
      t.string :title, null: false
      t.string :body
      t.string :url
      t.datetime :read_at
      t.datetime :created_at, null: false
    end
    add_index :notifications, %i[user_id id]
    add_index :notifications, :user_id, where: "read_at IS NULL", name: "index_notifications_unread"

    create_table :kyc_applications do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :user, null: false, foreign_key: true
      t.references :ops_approval, foreign_key: true
      t.integer :target_tier, null: false
      t.string :full_name, null: false
      t.string :father_name
      t.text :cnic, null: false                  # encrypted (deterministic)
      t.date :date_of_birth, null: false
      t.text :address                            # encrypted
      t.date :cnic_issue_date
      t.string :occupation
      t.string :source_of_funds
      t.string :nadra_status, null: false, default: "pending"
      t.integer :nadra_score
      t.string :nadra_ref
      t.string :status, null: false, default: "submitted"
      t.string :rejection_reason
      t.datetime :decided_at
      t.timestamps
    end

    # ---------- 14. cards ----------
    change_table :cards do |t|
      t.string :label, null: false, default: "Everyday"
      t.string :kind, null: false, default: "standard"
      t.string :locked_merchant
      t.bigint :daily_limit_minor, null: false, default: 10_000_000
      t.string :blocked_mccs, array: true, null: false, default: []
      t.boolean :atm_enabled, null: false, default: true
      t.boolean :contactless_enabled, null: false, default: true
      t.string :pan_fingerprint
    end
    add_index :cards, :pan_fingerprint, unique: true
    # several cards per user (virtual, single-use, merchant-locked); the cap is Card::MAX_ACTIVE, checked under the user lock
    remove_index :cards, %i[user_id mode], unique: true, where: "status::text <> 'closed'::text", name: "index_cards_on_user_id_and_mode"
    add_index :cards, %i[user_id mode]
    add_check_constraint :cards, "kind IN ('standard','single_use','merchant_locked')", name: "card_kind_valid"

    change_table :card_authorizations do |t|
      t.string :channel, null: false, default: "online"
      t.bigint :fee_minor, null: false, default: 0
      t.string :three_ds, null: false, default: "not_required"
      t.references :payment_intent, foreign_key: true
    end
    add_index :card_authorizations, %i[card_id created_at]

    create_table :card_challenges do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :card, null: false, foreign_key: true
      t.references :payment_intent, null: false, foreign_key: true
      t.references :user, null: false, foreign_key: true
      t.bigint :amount_minor, null: false
      t.string :code_digest, null: false
      t.string :status, null: false, default: "pending"
      t.integer :attempts, null: false, default: 0
      t.datetime :expires_at, null: false
      t.timestamps
    end

    # ---------- 15. risk ----------
    change_table :devices do |t|
      t.string :fingerprint
      t.jsonb :signals, null: false, default: {}
    end
    change_table :users do |t|
      t.datetime :frozen_at
      t.string :frozen_reason
    end
    create_table :risk_cases do |t|
      t.string :public_id, null: false, index: { unique: true }
      t.references :user, foreign_key: true
      t.references :merchant, foreign_key: true
      t.references :assigned_to, foreign_key: { to_table: :users }
      t.string :title, null: false
      t.string :severity, null: false, default: "medium"
      t.string :status, null: false, default: "open"
      t.string :str_reference
      t.jsonb :notes, null: false, default: []
      t.timestamps
      t.check_constraint "status IN ('open','frozen','released','str_filed','closed')", name: "risk_case_status_valid"
    end
    change_table :risk_alerts do |t|
      t.references :risk_case, foreign_key: true
      t.references :merchant, foreign_key: true
    end
  end
end
