# Rolling reserve for risky merchants (what acquirers do): reserve_bps of the net
# volume of the last reserve_days days is held back from payouts in
# merchant:<id>:reserve and released automatically as days roll off the window.
#   top-up   "reserve:<m>:<mode>:<n>"  Dr merchant available / Cr merchant:reserve
#   release  "reserve:<m>:<mode>:<n>"  Dr merchant:reserve    / Cr merchant available
# Rebalanced before every payout (instant, standard, daily settlement) under the
# reserve row lock, so two payouts can't both count the same money as free.
module ReserveService
  module_function

  def target_minor(merchant, mode, now: Time.current)
    return 0 if merchant.reserve_bps.zero? || merchant.reserve_days.zero?
    net = PaymentIntent.where(merchant:, mode:, status: %w[succeeded partially_refunded])
                       .where(succeeded_at: (now - merchant.reserve_days.days)..now).sum("amount_minor - fee_minor - refunded_minor")
    net * merchant.reserve_bps / 10_000
  end

  def rebalance!(merchant:, mode:, now: Time.current)
    reserve = merchant.reserve_account(mode)
    return 0 if merchant.reserve_bps.zero? && reserve.balance_minor.zero?
    Account.transaction(requires_new: true) do
      reserve = Account.lock.find(reserve.id)
      diff = target_minor(merchant, mode, now:) - reserve.balance_minor
      if diff.positive?
        avail = MerchantFunds.available_minor(merchant, mode)
        diff = [diff, avail].min
        next 0 unless diff.positive?
        post!(merchant, mode, [Ledger.debit(merchant.available_account(mode), diff), Ledger.credit(reserve, diff)], "Rolling reserve held")
      elsif diff.negative?
        post!(merchant, mode, [Ledger.debit(reserve, -diff), Ledger.credit(merchant.available_account(mode), -diff)], "Rolling reserve released")
      end
      diff
    end
  end

  def post!(merchant, mode, lines, description)
    n = JournalEntry.where(mode:).where("reference LIKE ?", "reserve:#{merchant.public_id}:#{mode}:%").count + 1
    Ledger.post!(kind: "reserve", mode:, reference: "reserve:#{merchant.public_id}:#{mode}:#{n}", description:, lines:)
  end
end
