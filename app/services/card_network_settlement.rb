# W8 layers: daily settlement with the card network (sandbox scheme). Captured card spend and ATM
# cash accrue in the liability card:network (CardsService); once a day we pay the scheme from the
# trust account - money LEAVING the platform, so it stops while the book is frozen.
#
#   "card_network:settle:<mode>:<date>"   Dr card:network / Cr bank:trust   (whole balance)
#
# Safeguarding: owed and trust fall by the same amount. The reference makes a second run for the
# same day a no-op (DuplicateReference).
module CardNetworkSettlement
  module_function

  def run!(mode:, business_date: Date.current)
    MoneyOutFreeze.check!(mode)
    net = Account.system!("card:network", mode)
    Account.transaction(requires_new: true) do
      amount = Account.lock.find(net.id).balance_minor
      next 0 unless amount.positive?
      Ledger.post!(kind: "card_network_settlement", mode:, reference: "card_network:settle:#{mode}:#{business_date}",
                   description: "Card network settlement #{business_date}",
                   lines: [Ledger.debit(net, amount), Ledger.credit(Account.system!("bank:trust", mode), amount)])
      amount
    end
  rescue Ledger::DuplicateReference
    0
  end

  def run_all!
    Account::MODES.sum do |m|
      run!(mode: m)
    rescue MoneyOutFreeze::Frozen
      OpsAlerts.raise!("card_network_settlement_frozen", key: "#{m}:#{Date.current}", message: "Card network settlement #{m} skipped: money out is frozen")
      0
    end
  end
end
