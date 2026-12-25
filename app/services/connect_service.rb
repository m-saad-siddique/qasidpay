# Marketplace / split payments (Stripe Connect "destination charges" + "separate
# charges and transfers"; Adyen-style split where the sub-merchant bears the processing fee).
#
#   destination charge of A with application fee F, processing fee P:
#     payment   Dr customer A / Cr platform pending A-P / Cr revenue:fees P      (normal payment)
#     transfer  "connect:<ctr>"  Dr platform available A-P-F / Cr connected pending A-P-F
#     -> platform keeps F (its revenue), connected gets A-P-F, QasidPay keeps P
#   refund of R: transfer reversed pro rata  "connect_rev:<re>"  Dr connected / Cr platform
#     (if the connected account has already been paid out, the platform bears it, as in Stripe)
module ConnectService
  Error = Class.new(StandardError)
  module_function

  def create_account!(platform:, name:, email: nil, settlement_iban: nil, mcc: "5999", mode: "test")
    raise Error, "connected accounts cannot have their own connected accounts" if platform.connected?
    screening = SanctionsScreening.screen(name)   # W8: connected accounts are onboarded merchants too
    if screening.block?
      SanctionsScreening.record!(screening, context: "connected_account", merchant: platform)
      raise Error, SanctionsScreening::NEUTRAL
    end
    m = Merchant.create!(platform:, name:, email:, settlement_iban:, mcc:, fee_bps: 0, settlement_speed: "daily")
    SanctionsScreening.record!(screening, context: "connected_account", merchant: m, subject: m, freeze: true)
    Event.emit!("account.created", mode:, merchant: platform, data: m.as_api_json)
    m
  end

  # Separate transfer from the platform's available balance (no advance: must be funded).
  def transfer!(platform:, destination:, amount_minor:, mode:, description: nil, intent: nil)
    amount = MinorUnits.parse!(amount_minor)
    raise Error, "destination is not your connected account" unless destination.platform_id == platform.id
    raise Error, "amount must be at least 100" if amount < 100
    ConnectTransfer.transaction(requires_new: true) do
      ct = ConnectTransfer.create!(platform:, destination:, mode:, amount_minor: amount, description:, payment_intent: intent)
      entry = Ledger.post!(kind: "connect_transfer", mode:, reference: "connect:#{ct.public_id}",
        description: "Transfer to #{destination.name}", metadata: { platform: platform.public_id, payment_intent: intent&.public_id },
        lines: [Ledger.debit(platform.available_account(mode), amount), Ledger.credit(destination.pending_account(mode), amount)])
      ct.update!(journal_entry_id: entry.id)
      Event.emit!("transfer.created", mode:, merchant: platform, data: ct.as_api_json)
      ct
    end
  rescue Ledger::InsufficientFunds
    raise Error, "platform balance is too low for this transfer"
  end

  # Caller (PaymentsService.succeed!) holds the intent lock inside its transaction.
  def transfer_for_charge!(intent)
    amount = intent.amount_minor - intent.fee_minor - intent.application_fee_minor
    return unless amount.positive?
    MerchantFunds.settle_first!(intent) if intent.merchant.instant_settlement?
    transfer!(platform: intent.merchant, destination: intent.transfer_destination, amount_minor: amount, mode: intent.mode,
              description: "Destination charge #{intent.public_id}", intent:)
  end

  def reverse_for_refund!(intent:, refund:, amount:)
    ct = ConnectTransfer.lock.find_by!(payment_intent: intent)
    rev = [(ct.amount_minor * amount / intent.amount_minor), ct.amount_minor - ct.reversed_minor].min
    return unless rev.positive?
    MerchantFunds.settle_first!(intent) if intent.merchant.instant_settlement?
    Ledger.post!(kind: "connect_reversal", mode: intent.mode, reference: "connect_rev:#{refund.public_id}",
      description: "Transfer reversal from #{ct.destination.name}",
      lines: [Ledger.debit(ct.destination.pending_account(intent.mode), rev), Ledger.credit(intent.merchant.available_account(intent.mode), rev)])
    ct.update!(reversed_minor: ct.reversed_minor + rev)
    Event.emit!("transfer.reversed", mode: intent.mode, merchant: intent.merchant, data: ct.as_api_json)
  rescue Ledger::InsufficientFunds
    nil   # connected account already paid out: the platform bears the refund
  end
end
