# Savings pots: money moves between the wallet and pot:<id> (both are the customer's
# e-money, so safeguarding is unchanged). A pot can be locked until a date.
#   deposit  "pot:<id>:in:<key>"   Dr wallet / Cr pot
#   withdraw "pot:<id>:out:<key>"  Dr pot / Cr wallet         (refused while locked)
#   round-up "roundup:<payment>"   Dr wallet / Cr pot  (spare change to the next Rs 100)
module PotsService
  Error = Class.new(StandardError)
  ROUND_TO = 100_00
  module_function

  def create!(user:, mode:, name:, goal_minor: nil, locked_until: nil, round_up: false)
    raise Error, "at most 10 pots" if user.pots.where(mode:, status: "active").count >= 10
    lock = locked_until.presence && Date.parse(locked_until.to_s)
    raise Error, "lock date must be in the future" if lock && lock <= Date.current
    Pot.transaction(requires_new: true) do
      user.pots.where(mode:, round_up: true).update_all(round_up: false) if round_up   # one round-up pot
      user.pots.create!(mode:, name:, goal_minor: goal_minor.presence && Integer(goal_minor), locked_until: lock, round_up:)
    end
  rescue Date::Error
    raise Error, "invalid lock date"
  end

  def deposit!(pot:, amount_minor:, key: SecureRandom.uuid)
    move!(pot, MinorUnits.parse!(amount_minor), "in", key)
  end

  def withdraw!(pot:, amount_minor:, key: SecureRandom.uuid)
    raise Error, "this pot is locked until #{pot.locked_until}" if pot.locked?
    move!(pot, MinorUnits.parse!(amount_minor), "out", key)
  end

  def move!(pot, amount, dir, key)
    raise Error, "amount must be positive" unless amount.positive?
    # W8: status is checked under the pot's row lock (close! takes the same lock). Checked
    # on a stale row, a deposit racing a close landed in the closed pot (redteam ds-06b).
    Pot.transaction(requires_new: true) do
      pot.lock!
      raise Error, "pot is closed" unless pot.status == "active"
      wallet = pot.user.wallet(pot.mode)
      lines = dir == "in" ? [Ledger.debit(wallet, amount), Ledger.credit(pot.account, amount)] : [Ledger.debit(pot.account, amount), Ledger.credit(wallet, amount)]
      Ledger.post!(kind: "pot_#{dir == 'in' ? 'deposit' : 'withdrawal'}", mode: pot.mode, reference: "pot:#{pot.public_id}:#{dir}:#{key}",
                   description: "#{dir == 'in' ? 'To' : 'From'} pot · #{pot.name}", lines:)
    end
  rescue Ledger::InsufficientFunds
    raise Error, dir == "in" ? "not enough wallet balance" : "the pot doesn't have that much"
  end

  # Close = empty it back to the wallet (unless locked).
  def close!(pot:)
    raise Error, "this pot is locked until #{pot.locked_until}" if pot.locked?
    Pot.transaction(requires_new: true) do
      pot.lock!
      bal = pot.account.reload.balance_minor
      move!(pot, bal, "out", "close") if bal.positive?
      pot.update!(status: "closed", round_up: false)
    end
  end

  # Best effort: never fails the payment that triggered it.
  def round_up!(user:, spent_minor:, mode:, reference:)
    pot = user.pots.find_by(mode:, round_up: true, status: "active") or return nil
    spare = (ROUND_TO - spent_minor % ROUND_TO) % ROUND_TO
    return nil unless spare.positive?
    Pot.transaction(requires_new: true) do
      pot.lock!
      next nil unless pot.status == "active" && pot.round_up   # W8: re-checked under the lock (close! races)
      Ledger.post!(kind: "pot_roundup", mode:, reference:, description: "Round-up to pot · #{pot.name}",
                   lines: [Ledger.debit(user.wallet(mode), spare), Ledger.credit(pot.account, spare)])
    end
  rescue Ledger::InsufficientFunds, Ledger::DuplicateReference
    nil
  end
end
