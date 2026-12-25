# Card payments, the way card networks work:
#   AUTHORIZE  merchant asks "can this card pay Rs X?"  -> we HOLD the money
#              Dr wallet / Cr card:holds   (customer can't spend it twice)
#   CAPTURE    merchant takes it (same or lower amount, e.g. a tip-less bill)
#              Dr card:holds / Cr card:network  (+ release any uncaptured part back)
#   VOID/EXPIRE merchant cancels or never captures (holds expire after 7 days)
#              Dr card:holds / Cr wallet
module CardsService
  HOLD_DAYS = 7
  Declined = Class.new(StandardError) { attr_accessor :auth }
  module_function

  ATM_FEE_MINOR = 2_500          # Rs 25 per withdrawal (1Link-style off-us fee)
  ATM_MAX_MINOR = 5_000_000      # Rs 50,000 per withdrawal

  # W4 card controls. Returns a decline reason or nil. The daily-limit sum is read
  # under the card row lock by every caller (card.lock! first), so two parallel
  # authorizations cannot both slip under the limit.
  def control_failure(card, amount_minor:, merchant_name:, mcc:, channel: "online")
    amount = MinorUnits.parse!(amount_minor)
    if card.status != "active" then "card_#{card.status}"
    elsif card.user.respond_to?(:frozen_account?) && card.user.frozen_account? then "account_frozen"
    elsif channel == "online" && !card.online_enabled then "online_disabled"
    elsif channel == "atm" && !card.atm_enabled then "atm_disabled"
    elsif channel == "contactless" && !card.contactless_enabled then "contactless_disabled"
    elsif card.blocked_mccs.include?(mcc.to_s) then "merchant_category_blocked"
    elsif card.kind == "merchant_locked" && card.locked_merchant.present? && card.locked_merchant.casecmp(merchant_name.to_s) != 0 then "merchant_not_allowed"
    elsif card.single_use? && card.authorizations.where(status: %w[held captured]).exists? then "card_already_used"
    elsif amount > card.per_txn_limit_minor then "over_card_limit"
    elsif card.spent_today_minor + amount > card.daily_limit_minor then "over_daily_limit"
    elsif card.mode == "test" && amount % 100 == 5 then "suspected_fraud"   # sandbox magic
    end
  end

  def authorize!(card:, amount_minor:, merchant_name:, mcc: "5999", online: true, channel: nil)
    amount = MinorUnits.parse!(amount_minor)
    channel ||= online ? "online" : "contactless"
    CardAuthorization.transaction(requires_new: true) do
      card.lock!
      reason = control_failure(card, amount_minor: amount, merchant_name:, mcc:, channel:)
      raise Declined, reason if reason
      auth = card.authorizations.create!(merchant_name:, mcc:, amount_minor: amount, status: "held", channel:, expires_at: HOLD_DAYS.days.from_now)
      entry = Ledger.post!(kind: "card_hold", mode: card.mode, reference: "card:#{auth.public_id}:hold",
        description: "Card hold · #{merchant_name}",
        lines: [Ledger.debit(card.user.wallet(card.mode), amount), Ledger.credit(Account.system!("card:holds", card.mode), amount)])
      auth.update!(hold_entry: entry)
      auth
    end
  rescue Ledger::InsufficientFunds
    decline!(card, amount, merchant_name, mcc, "insufficient_funds", channel)
  rescue Declined => e
    raise if e.auth
    decline!(card, amount, merchant_name, mcc, e.message, channel)
  end

  # ATM cash withdrawal: one final entry (no hold - the cash is dispensed at once).
  #   "atm:<auth>"  Dr wallet amount+fee / Cr card:network amount (settled with the ATM network) / Cr revenue:fees fee
  def atm_withdraw!(card:, amount_minor:, atm_name: "1Link ATM")
    amount = MinorUnits.parse!(amount_minor)
    raise ArgumentError, "amount must be a multiple of Rs 500, up to Rs 50,000" unless (amount % 50_000).zero? && amount.between?(50_000, ATM_MAX_MINOR)
    CardAuthorization.transaction(requires_new: true) do
      card.lock!
      reason = control_failure(card, amount_minor: amount, merchant_name: atm_name, mcc: "6011", channel: "atm")
      raise Declined, reason if reason
      auth = card.authorizations.create!(merchant_name: atm_name, mcc: "6011", amount_minor: amount, captured_minor: amount, status: "captured",
                                         channel: "atm", fee_minor: ATM_FEE_MINOR)
      mode = card.mode
      entry = Ledger.post!(kind: "atm_withdrawal", mode:, reference: "atm:#{auth.public_id}", description: "ATM cash · #{atm_name}",
        metadata: { fee: ATM_FEE_MINOR },
        lines: [Ledger.debit(card.user.wallet(mode), amount + ATM_FEE_MINOR),
                Ledger.credit(Account.system!("card:network", mode), amount),
                Ledger.credit(Account.system!("revenue:fees", mode), ATM_FEE_MINOR)])
      auth.update!(final_entry: entry)
      auth
    end
  rescue Ledger::InsufficientFunds
    decline!(card, amount, atm_name, "6011", "insufficient_funds", "atm")
  rescue Declined => e
    raise if e.auth
    decline!(card, amount, atm_name, "6011", e.message, "atm")
  end

  def decline!(card, amount, merchant_name, mcc, reason, channel = "online")
    auth = card.authorizations.create!(merchant_name:, mcc:, amount_minor: amount, status: "declined", decline_reason: reason, channel:)
    RiskEngine.assess_card_decline(card, merchant_name:)
    err = Declined.new(reason)
    err.auth = auth
    raise err
  end

  def capture!(auth:, amount_minor: nil)
    CardAuthorization.transaction(requires_new: true) do
      auth.lock!
      return auth if auth.status == "captured"
      raise ArgumentError, "authorization is #{auth.status}" unless auth.status == "held"
      take = MinorUnits.parse!(amount_minor || auth.amount_minor)
      raise ArgumentError, "capture exceeds hold" unless take.between?(1, auth.amount_minor)
      mode = auth.card.mode
      lines = [Ledger.debit(Account.system!("card:holds", mode), auth.amount_minor),
               Ledger.credit(Account.system!("card:network", mode), take)]
      lines << Ledger.credit(auth.card.user.wallet(mode), auth.amount_minor - take) if take < auth.amount_minor
      entry = Ledger.post!(kind: "card_capture", mode:, reference: "card:#{auth.public_id}:final",
                           description: "Card payment · #{auth.merchant_name}", lines:)
      auth.update!(status: "captured", captured_minor: take, final_entry: entry)
      auth
    end
  end

  def void!(auth:, reason: "voided")
    CardAuthorization.transaction(requires_new: true) do
      auth.lock!
      return auth unless auth.status == "held"
      mode = auth.card.mode
      entry = Ledger.post!(kind: "card_release", mode:, reference: "card:#{auth.public_id}:final",
        description: "Card hold released · #{auth.merchant_name}",
        lines: [Ledger.debit(Account.system!("card:holds", mode), auth.amount_minor), Ledger.credit(auth.card.user.wallet(mode), auth.amount_minor)])
      auth.update!(status: reason == "expired" ? "expired" : "voided", final_entry: entry)
      auth
    end
  end
end
