# Wallet-to-wallet (P2P) transfer.
# The limit checks and the money movement happen under the SAME row lock;
# otherwise two parallel transfers could each pass the daily-limit check
# ("check-then-act" race) and together exceed it.
class TransfersService
  class Rejected < StandardError
    attr_reader :code
    def initialize(code, msg) = (@code = code; super(msg))
  end

  def self.send_money!(sender:, recipient_handle:, amount_minor:, note: nil, mode: "live", context: nil)
    amount_minor = MinorUnits.parse!(amount_minor)
    recipient = User.find_by_handle_or_contact(recipient_handle)
    raise Rejected.new("recipient_not_found", "No QasidPay user with that @handle, email or phone") unless recipient
    raise Rejected.new("self_transfer", "You cannot send money to yourself") if recipient.id == sender.id
    raise Rejected.new("amount_invalid", "Amount must be at least Rs 1") if amount_minor < 1_00
    raise Rejected.new("kyc_required", "Complete KYC to send money") if sender.kyc_tier.zero?
    raise Rejected.new("account_frozen", "Your account is frozen - contact support") if sender.frozen_account?
    raise Rejected.new("limit_per_txn", "Above your per-transaction limit") if amount_minor > sender.limits[:per_txn]

    # W8: a decoy (honeytoken) payee: nobody legitimate knows it -> alarm + refuse
    if Honeytoken.payee_user_ids.include?(recipient.id)
      Honeytoken.check("payee", recipient.email_address, ip: Current.ip_address, session: Current.session, detail: "transfer from user #{sender.id}")
      raise Rejected.new("recipient_not_found", "No QasidPay user with that @handle, email or phone")
    end

    from = sender.wallet(mode)
    to   = recipient.wallet(mode)

    # requires_new: a REAL savepoint. Without it, when we are called inside another
    # transaction (the idempotency wrapper) and Ledger.post! fails, the Transfer row
    # created below would survive and commit as a "ghost" completed transfer.
    result = ActiveRecord::Base.transaction(requires_new: true) do
      # Lock both wallets (ascending id => no deadlocks) BEFORE checking limits.
      locked = Account.where(id: [from.id, to.id]).order(:id).lock("FOR UPDATE").index_by(&:id)
      # W8 (money): the risk rules COUNT this sender's recent transfers (velocity 10/min,
      # structuring), so they are check-then-act too and run under the sender's wallet lock.
      # Before, 200 parallel requests all counted 0 and 50 passed a 10/min rule (redteam
      # lim-01). A refusal is RETURNED, not raised, so the RiskAlert row it wrote commits.
      risk = RiskEngine.assess_transfer(sender:, recipient:, amount_minor:, context:)
      next risk if %i[block step_up].include?(risk.action)
      if sender.sent_today_minor + amount_minor > sender.limits[:daily]
        raise Rejected.new("limit_daily", "This would exceed your daily limit")
      end
      if locked.fetch(to.id).balance_minor + amount_minor > recipient.limits[:balance]   # fresh: read under the lock
        raise Rejected.new("recipient_limit", "The recipient's wallet limit would be exceeded")
      end

      # Post first, then write the business row WITH its entry id (one INSERT instead of
      # INSERT + UPDATE, W3). Both sit in this savepoint: if either fails, neither exists.
      public_id = Transfer.new_public_id
      entry = Ledger.post!(kind: "transfer", mode:, reference: "transfer:#{public_id}",
        description: "#{sender.first_name} → #{recipient.first_name}#{": #{note}" if note.present?}",
        metadata: { risk: risk.action },
        lines: [Ledger.debit(from, amount_minor), Ledger.credit(to, amount_minor)])
      Transfer.create!(public_id:, sender:, recipient:, amount_minor:, note:, mode:, status: "completed", journal_entry: entry)
    end
    if result.is_a?(RiskEngine::Decision)
      raise Rejected.new("step_up_required", result.message) if result.action == :step_up
      raise Rejected.new("risk_#{result.rule}", "Blocked by risk check: #{result.message}")
    end
    result
  rescue Ledger::InsufficientFunds
    raise Rejected.new("insufficient_funds", "Not enough balance")
  end
end
