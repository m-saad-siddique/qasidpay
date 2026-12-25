# Taking money back from a merchant (disputes, fees, reversals) uses the same rule as
# refunds (InstantSettlementService.post_refund!): first their available balance
# (settled for instant merchants, pending for daily ones), and any shortfall is
# advanced by us and becomes a merchant receivable, funded from capital so
# safeguarding (trust >= owed) holds:
#   Dr merchant available  from_balance
#   Dr merchant:receivable short      Dr bank:trust short / Cr capital:advances short
# Caller is inside a transaction; locks follow the refund path's order.
module MerchantFunds
  module_function

  # Lines that DEBIT `amount` from the merchant (caller adds the matching credit).
  def take_lines(merchant, mode, amount)
    primary = merchant.available_account(mode)
    receivable = merchant.receivable_account(mode)
    if primary.track_balance
      InstantSettlementService.lock_merchant_balances!(primary, receivable)
      available = primary.reload.balance_minor
    else
      InstantSettlementService.lock_merchant_balances!(receivable)
      Account.connection.execute(Account.sanitize_sql_array(["SELECT pg_advisory_xact_lock(?, 0)::text", primary.id]))
      available = primary.current_balance_minor
    end
    from = [[available, 0].max, amount].min
    short = amount - from
    lines = []
    lines << Ledger.debit(primary, from) if from.positive?
    if short.positive?
      lines += [Ledger.debit(receivable, short),
                Ledger.debit(Account.system!("bank:trust", mode), short), Ledger.credit(Account.system!("capital:advances", mode), short)]
    end
    lines
  end

  # Settle a due instant payment first (intent locked by caller), so claw-backs come
  # from the settled balance and the settlement leg can never be starved.
  def settle_first!(intent)
    InstantSettlementService.settle_locked!(intent) if intent.settlement_state == "due"
  end

  def available_minor(merchant, mode) = merchant.available_account(mode).current_balance_minor
end
