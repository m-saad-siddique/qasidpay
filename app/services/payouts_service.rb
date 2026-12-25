# Merchant payouts on demand (Stripe Instant Payouts model):
#   instant  1% (min Rs 10) fee, sent now on the instant rail (Raast)
#            "payout_fee:<bt>"  Dr merchant available / Cr revenue:fees   fee
#   standard free, sent with the next bank batch (arrives next business day)
#   both     BankingService.start_payout!: Dr available / Cr payouts:in_flight -> bank -> settled or reversed
# Schedules: daily | weekly (on payout_weekday) | manual (only on demand). Rolling
# reserve is rebalanced first, so reserved money can never be paid out.
module PayoutsService
  Error = Class.new(StandardError)
  INSTANT_FEE_BPS = 100
  INSTANT_FEE_MIN = 10_00
  MIN_PAYOUT = 100_00
  module_function

  def instant_fee(amount) = [amount * INSTANT_FEE_BPS / 10_000, INSTANT_FEE_MIN].max

  def due_today?(merchant, date = Date.current)
    case merchant.payout_schedule
    when "manual" then false
    when "weekly" then date.wday == merchant.payout_weekday
    else true
    end
  end

  def available_minor(merchant, mode) = MerchantFunds.available_minor(merchant, mode)

  def create!(merchant:, mode:, amount_minor:, method: "standard")
    amount = MinorUnits.parse!(amount_minor)
    raise Error, "method must be instant or standard" unless %w[instant standard].include?(method)
    raise Error, "minimum payout is Rs #{MIN_PAYOUT / 100}" if amount < MIN_PAYOUT
    raise Error, "account frozen - payouts are paused" if merchant.frozen_merchant?
    fee = method == "instant" ? instant_fee(amount) : 0
    source = merchant.available_account(mode)
    BankTransfer.transaction(requires_new: true) do
      ReserveService.rebalance!(merchant:, mode:)
      bt = BankingService.start_payout!(source:, amount_minor: amount, iban: merchant.settlement_iban || "PK00QASD0000000000000000", mode:, merchant:, on_demand: true)
      if fee.positive?
        Ledger.post!(kind: "payout_fee", mode:, reference: "payout_fee:#{bt.public_id}", description: "Instant payout fee",
                     lines: [Ledger.debit(source, fee), Ledger.credit(Account.system!("revenue:fees", mode), fee)])
      end
      bt.update!(kind: method == "instant" ? "instant_payout" : "standard_payout", fee_minor: fee, rail: method == "instant" ? "raast" : "ibft")
      Event.emit!("payout.created", mode:, merchant:, data: bt.as_api_json)
      bt
    end
  rescue MoneyOutFreeze::Frozen, MerchantBreaker::Open => e   # W8 layers: a safety stop, not a balance problem
    raise Error, e.message
  rescue BankingService::Error, Ledger::InsufficientFunds
    raise Error, "available balance is too low (#{Books.fmt(available_minor(merchant, mode))} available#{", fee #{Books.fmt(fee)}" if fee.to_i.positive?})"
  end
end
