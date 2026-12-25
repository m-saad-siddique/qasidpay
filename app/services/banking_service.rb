# Money in (top-up) and money out (withdrawal / merchant payout) via the bank.
#
# Top-up:  user asks -> bank collects from their account -> bank calls us back
#          -> Dr bank:trust / Cr wallet          (only when the bank CONFIRMS)
# Payout:  Dr wallet-or-merchant / Cr payouts:in_flight  (money reserved now)
#          -> bank pays -> callback completed -> Dr in_flight / Cr bank:trust
#          -> callback failed               -> Dr in_flight / Cr back to source
module BankingService
  class Error < StandardError; end
  module_function

  def request_topup!(user:, amount_minor:, iban:, mode: "live")
    amount_minor = MinorUnits.parse!(amount_minor)
    raise Error, "Amount must be between Rs 100 and your wallet limit" unless amount_minor.between?(100_00, user.limits[:balance])
    iban = checked_iban!(iban)   # W8: ISO 13616 MOD 97-10 before we ask the bank
    bt = BankTransfer.create!(direction: "inbound", mode:, status: "pending", amount_minor:, user:, iban_masked: mask(iban))
    res = BankClient.post("/v1/collections", { reference: bt.public_id, amount: amount_minor, iban:, mode: }, idempotency_key: bt.public_id)
    bt.update!(external_ref: res.fetch("external_ref"))
    bt
  end

  # Raised when the W8 behaviour score refuses a withdrawal (`code` step_up_required / risk_behaviour).
  class RiskRefused < Error
    attr_reader :code
    def initialize(code, msg) = (@code = code; super(msg))
  end

  # `context`: the web caller's BehaviourRisk context (W8). The wallet row is locked FIRST (as in
  # RaastService.send!, same order: wallet -> DualControl lock), so the score's velocity / last-hour
  # reads are not check-then-act; a refusal is returned out of the savepoint so its RiskAlert commits.
  def request_withdrawal!(user:, amount_minor:, iban:, mode: "live", context: nil)
    amount_minor = MinorUnits.parse!(amount_minor)
    iban = checked_iban!(iban)   # W8: a typo'd IBAN never reserves money or reaches the bank
    res = BankTransfer.transaction(requires_new: true) do
      Account.lock.find(user.wallet(mode).id)
      risk = RiskEngine.assess_bank_payment(sender: user, amount_minor:, context:, iban_masked: mask(iban))
      next risk if %i[block step_up].include?(risk.action)
      start_payout!(source: user.wallet(mode), amount_minor:, iban:, mode:, user:, on_demand: true)
    end
    if res.is_a?(RiskEngine::Decision)
      raise RiskRefused.new("step_up_required", res.message) if res.action == :step_up
      raise RiskRefused.new("risk_#{res.rule}", "Blocked by risk check: #{res.message}")
    end
    res
  end

  # Reserve the money in the ledger FIRST, then ask the bank (in a job).
  #
  # W8 layers (docs/upgrade/W8-parts/layers-controls.md) - the one choke point for money out:
  #   MoneyOutFreeze  book-level kill switch (LedgerMonitor) -> MoneyOutFreeze::Frozen
  #   MerchantBreaker merchant circuit breaker open          -> MerchantBreaker::Open
  #   DualControl     on_demand (withdrawal / Raast / merchant payout) >= limit or 24 h sum above it:
  #                   reserved the same way but status 'awaiting_approval' + a four-eyes approval;
  #                   BankPayoutJob waits until a second ops user releases it.
  def start_payout!(source:, amount_minor:, iban:, mode:, user: nil, merchant: nil, on_demand: false)
    bt = BankTransfer.transaction(requires_new: true) do
      layers = LayersSchema.ready?
      if layers
        MoneyOutFreeze.check!(mode)
        MerchantBreaker.check_payout!(merchant, mode)
      end
      held = layers && on_demand && DualControl.needs_approval?(amount_minor:, mode:, user:, merchant:)
      bt = BankTransfer.create!(direction: "outbound", mode:, status: held ? "awaiting_approval" : "pending", amount_minor:, user:, merchant:,
                                iban_masked: mask(iban), **(layers ? { on_demand: } : {}))
      entry = Ledger.post!(kind: "payout_start", mode:, reference: "bank:#{bt.public_id}:start",
        description: "Payout to #{bt.iban_masked}",
        metadata: { source_account_id: source.id },
        lines: [Ledger.debit(source, amount_minor), Ledger.credit(Account.system!("payouts:in_flight", mode), amount_minor)])
      bt.update!(journal_entry: entry)
      DualControl.request!(bt) if held
      bt
    end
    BankPayoutJob.perform_later(bt.id, iban)   # a held transfer: the job waits (retries) until it is released
    bt
  rescue Ledger::InsufficientFunds
    raise Error, "Not enough balance"
  end

  # Called by the signed bank webhook AND by the status poller. Safe to call
  # any number of times for the same transfer: only the first one moves money.
  def apply_bank_status!(external_ref:, status:, reason: nil)
    BankTransfer.transaction(requires_new: true) do
      bt = BankTransfer.lock.find_by(external_ref:) or return :unknown
      return :already_final unless bt.status == "pending"

      mode = bt.mode
      trust = Account.system!("bank:trust", mode)
      case [bt.direction, status]
      when ["inbound", "completed"]
        entry = Ledger.post!(kind: "topup", mode:, reference: "bank:#{bt.public_id}:complete",
          description: "Top-up from #{bt.iban_masked}",
          lines: [Ledger.debit(trust, bt.amount_minor), Ledger.credit(bt.user.wallet(mode), bt.amount_minor)])
      when ["outbound", "completed"]
        entry = Ledger.post!(kind: "payout_complete", mode:, reference: "bank:#{bt.public_id}:complete",
          description: "Payout settled to #{bt.iban_masked}",
          lines: [Ledger.debit(Account.system!("payouts:in_flight", mode), bt.amount_minor), Ledger.credit(trust, bt.amount_minor)])
      when ["outbound", "failed"]
        source = Account.find(bt.journal_entry.metadata.fetch("source_account_id"))
        entry = Ledger.post!(kind: "payout_reversal", mode:, reference: "bank:#{bt.public_id}:reverse",
          description: "Payout failed – funds returned",
          lines: [Ledger.debit(Account.system!("payouts:in_flight", mode), bt.amount_minor), Ledger.credit(source, bt.amount_minor)])
      when ["inbound", "failed"]
        entry = nil
      else
        return :ignored
      end
      bt.update!(status:, completion_entry: entry, failure_reason: reason)
      if bt.merchant
        Event.emit!("payout.#{status == 'completed' ? 'paid' : 'failed'}", mode:, merchant: bt.merchant,
          data: { id: bt.public_id, amount: bt.amount_minor, status: })
        SettlementBatch.where(bank_transfer_id: bt.id).update_all(status: status == "completed" ? "paid" : "failed")
      end
      :applied
    end
  end

  # W8: normalised PK IBAN or Error (the checksum catches every single typo and adjacent swap).
  def checked_iban!(iban)
    msg = Iban.error(iban, country: "PK")
    raise Error, "IBAN #{msg}" if msg
    Iban.normalize(iban)
  end

  def mask(iban) = iban.to_s.gsub(/\s/, "").then { |s| s.length > 8 ? "#{s[0, 4]} •••• #{s[-4..]}" : "••••" }
end
