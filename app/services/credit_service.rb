# "Pay later" credit line.
# Lending is NOT free money: when a customer borrows Rs X, their e-money grows by X,
# so the company must move X of its OWN capital into the safeguarded trust account,
# otherwise customer funds would no longer be fully backed.
#   draw:  Dr credit:<user> X   Cr wallet X        (customer owes us, has money)
#          Dr bank:trust    X   Cr capital:lending X  (we fund it)
#   repay: the exact reverse.
module CreditService
  Error = Class.new(StandardError)
  module_function

  def line_for(user, mode)
    CreditLine.find_or_create_by!(user:, mode:) { |l| l.limit_minor = CreditLine::LIMITS.fetch(user.kyc_tier) }
  rescue ActiveRecord::RecordNotUnique
    CreditLine.find_by!(user:, mode:)
  end

  def draw!(user:, amount_minor:, mode:)
    amount = MinorUnits.parse!(amount_minor)
    line = line_for(user, mode)
    raise Error, "Credit line not available" unless line.status == "active" && line.limit_minor.positive?
    CreditLine.transaction(requires_new: true) do
      recv = Account.where(id: line.receivable.id).lock("FOR UPDATE").first   # serialize draws per user
      raise Error, "Only #{amount_fmt(line.limit_minor - recv.balance_minor)} of credit available" if recv.balance_minor + amount > line.limit_minor
      Ledger.post!(kind: "credit_draw", mode:, reference: "credit:#{user.id}:#{SecureRandom.uuid}", description: "Pay later · credit used",
        lines: [Ledger.debit(recv, amount), Ledger.credit(user.wallet(mode), amount),
                Ledger.debit(Account.system!("bank:trust", mode), amount), Ledger.credit(Account.system!("capital:lending", mode), amount)])
    end
  end

  def repay!(user:, amount_minor:, mode:)
    amount = MinorUnits.parse!(amount_minor)
    line = line_for(user, mode)
    CreditLine.transaction(requires_new: true) do
      recv = Account.where(id: line.receivable.id).lock("FOR UPDATE").first
      amount = [amount, recv.balance_minor].min
      raise Error, "Nothing to repay" unless amount.positive?
      Ledger.post!(kind: "credit_repay", mode:, reference: "credit-repay:#{user.id}:#{SecureRandom.uuid}", description: "Pay later · repayment",
        lines: [Ledger.debit(user.wallet(mode), amount), Ledger.credit(recv, amount),
                Ledger.debit(Account.system!("capital:lending", mode), amount), Ledger.credit(Account.system!("bank:trust", mode), amount)])
    end
  rescue Ledger::InsufficientFunds
    raise Error, "Not enough wallet balance to repay that much"
  end

  def amount_fmt(m) = "Rs #{format('%.2f', m / 100.0)}"
end
