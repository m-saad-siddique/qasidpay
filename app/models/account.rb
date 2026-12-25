# A ledger account ("bucket of money"). Chart of accounts per mode (test/live):
#
#  ASSET      bank:trust           money we really hold at the partner bank (safeguarded)
#  LIABILITY  wallet:<user>        e-money we owe each customer
#  LIABILITY  merchant:<id>:pending money we owe a merchant, not yet paid out
#  LIABILITY  payouts:in_flight    sent to the bank, waiting for confirmation
#  REVENUE    revenue:fees         our fee income (a HOT account, so track_balance=false)
#  LIABILITY  card:holds           card authorizations: reserved, not yet captured
#  LIABILITY  card:network         captured card spend we must pay the card network
#  ASSET      credit:<user>        what a customer owes on their credit line
#  EQUITY     capital:lending      company money that funds credit lines
#  LIABILITY  merchant:<id>:settled    merchant money already settled (instant settlement)
#  ASSET      merchant:<id>:receivable a merchant's debt to us (refund after settlement)
#  EQUITY     capital:advances     company money that funds such refunds
#
# Normal balance: assets grow with DEBITS, liabilities and revenue grow with CREDITS.
class Account < ApplicationRecord
  belongs_to :user, optional: true
  belongs_to :merchant, optional: true
  has_many :postings

  MODES = %w[test live].freeze

  def debit_normal? = kind == "asset"

  # Signed effect of one posting on this account's balance.
  def delta_for(direction, amount)
    (direction == "debit") == debit_normal? ? amount : -amount
  end

  # For hot accounts the cached column is not maintained; compute from history:
  # latest balance checkpoint + the postings after it (W3; was: SUM of every posting).
  def current_balance_minor
    return balance_minor if track_balance
    BalanceCheckpoint.balance_of(self)
  end

  # Everything we owe (customers + merchants) in one mode: cached balances in one SUM,
  # hot accounts via checkpoint + tail. (Was: load every account, one query each.)
  # PKR only (W4: foreign-currency wallets are safeguarded per currency, see Books.liabilities).
  def self.liabilities_minor(mode)
    where(mode:, kind: "liability", track_balance: true, currency: "PKR").sum(:balance_minor) +
      BalanceCheckpoint.balances_of(where(mode:, kind: "liability", track_balance: false).to_a).values.sum
  end

  # Balance for display of many accounts at once (hot ones batched in one query).
  def self.display_balances(accounts)
    hot = BalanceCheckpoint.balances_of(accounts.reject(&:track_balance))
    accounts.to_h { |a| [a.id, a.track_balance ? a.balance_minor : hot.fetch(a.id)] }
  end

  # The full re-sum, kept for the verifier and tests (O(all postings)).
  def balance_from_all_postings
    sums = Posting.where(account_id: id).group(:direction).sum(:amount_minor)
    delta_for("debit", sums.fetch("debit", 0)) + delta_for("credit", sums.fetch("credit", 0))
  end

  def self.system!(code, mode)
    spec = SYSTEM.fetch(code)
    find_or_create_by_code!("#{code}:#{mode}", name: spec[:name], kind: spec[:kind], mode:,
      allow_negative: spec.fetch(:allow_negative, false), track_balance: spec.fetch(:track_balance, true))
  end

  SYSTEM = {
    "bank:trust"        => { name: "Partner bank – trust account", kind: "asset" },
    "payouts:in_flight" => { name: "Payouts in flight", kind: "liability" },
    "revenue:fees"      => { name: "Fee revenue", kind: "revenue", track_balance: false },
    "card:holds"        => { name: "Card authorization holds", kind: "liability" },
    "card:network"      => { name: "Owed to card network (to settle)", kind: "liability" },
    "capital:lending"   => { name: "Company capital – lending", kind: "equity", allow_negative: true },
    # Company money that funds a refund when a merchant's settled balance is too
    # low (the merchant then owes us: merchant:<id>:receivable). See InstantSettlementService.
    "capital:advances"  => { name: "Company capital – merchant advances", kind: "equity", allow_negative: true }
  }.freeze

  def self.wallet_for(user, mode = "live")
    find_or_create_by_code!("wallet:#{user.id}:#{mode}", name: "#{user.full_name} wallet", kind: "liability", mode:, user:)
  end

  # Asset: money a customer owes us on their credit line.
  def self.credit_receivable(user, mode)
    find_or_create_by_code!("credit:#{user.id}:#{mode}", name: "#{user.full_name} – credit used", kind: "asset", mode:, user:)
  end

  def self.merchant_pending(merchant, mode)
    # Hot account: every payment credits it, so it is "computed on read" (no row lock).
    find_or_create_by_code!("merchant:#{merchant.id}:pending:#{mode}", name: "#{merchant.name} – pending", kind: "liability", mode:, merchant:, track_balance: false)
  end

  # LIABILITY: money already SETTLED to the merchant (instant settlement), theirs to pay out.
  def self.merchant_settled(merchant, mode)
    find_or_create_by_code!("merchant:#{merchant.id}:settled:#{mode}", name: "#{merchant.name} – settled", kind: "liability", mode:, merchant:)
  end

  # ASSET: what a merchant owes us (a refund we funded after their funds were settled out).
  def self.merchant_receivable(merchant, mode)
    find_or_create_by_code!("merchant:#{merchant.id}:receivable:#{mode}", name: "#{merchant.name} – owes us", kind: "asset", mode:, merchant:)
  end

  # Race-safe "get or create": two requests creating the same wallet at the same
  # time both end up with the one row (unique index on code decides the winner).
  def self.find_or_create_by_code!(code, **attrs)
    # Savepoint: inside a caller's transaction a unique violation would otherwise
    # abort the WHOLE transaction (PG::InFailedSqlTransaction), not just the insert.
    find_by(code:) || transaction(requires_new: true) { create!(code:, **attrs) }
  rescue ActiveRecord::RecordNotUnique
    find_by!(code:)
  end
end
