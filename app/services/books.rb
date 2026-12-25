# W4 chart of accounts (additions). Same rules as Account: every bucket is a row,
# created race-safely on first use. Foreign-currency accounts carry `currency`;
# a journal entry that touches two currencies must balance IN EACH currency
# (checked by Books.balanced_per_currency? before posting and by LedgerVerifier).
#
#  LIABILITY gateway:auth_holds        merchant authorizations, not captured yet (manual capture)
#  LIABILITY disputes:holds            money taken from merchants while a dispute is open
#  LIABILITY merchant:<id>:reserve     rolling reserve held back from a risky merchant
#  LIABILITY pot:<id>                  a customer's savings pot (still their e-money)
#  LIABILITY wallet:<user>:<mode>:<CUR> foreign-currency wallet
#  ASSET     bank:trust:<mode>:<CUR>   safeguarded money at the partner bank, per currency
#  EQUITY    fx:position:<mode>:<CUR>  treasury FX position (flat after each covered deal)
#  REVENUE   revenue:fx:<mode>:<CUR>   FX spread income
module Books
  CURRENCIES = %w[PKR USD AED GBP EUR SAR].freeze
  SYMBOLS = { "PKR" => "Rs", "USD" => "$", "AED" => "AED", "GBP" => "£", "EUR" => "€", "SAR" => "SAR" }.freeze

  module_function

  def acct(code, **attrs) = Account.find_or_create_by_code!(code, **attrs)

  def auth_holds(mode) = acct("gateway:auth_holds:#{mode}", name: "Gateway authorization holds", kind: "liability", mode:)
  def dispute_holds(mode) = acct("disputes:holds:#{mode}", name: "Dispute holds", kind: "liability", mode:)

  def reserve(merchant, mode)
    acct("merchant:#{merchant.id}:reserve:#{mode}", name: "#{merchant.name} – rolling reserve", kind: "liability", mode:, merchant:)
  end

  def pot(pot) = acct("pot:#{pot.id}:#{pot.mode}", name: "Pot · #{pot.name}", kind: "liability", mode: pot.mode, user_id: pot.user_id)

  def wallet(user, mode, currency = "PKR")
    return user.wallet(mode) if currency == "PKR"
    check!(currency)
    acct("wallet:#{user.id}:#{mode}:#{currency}", name: "#{user.full_name} #{currency} wallet", kind: "liability", mode:, user:, currency:)
  end

  def trust(mode, currency = "PKR")
    return Account.system!("bank:trust", mode) if currency == "PKR"
    check!(currency)
    acct("bank:trust:#{mode}:#{currency}", name: "Partner bank – trust (#{currency})", kind: "asset", mode:, currency:)
  end

  def fx_position(mode, currency)
    check!(currency)
    acct("fx:position:#{mode}:#{currency}", name: "FX position #{currency}", kind: "equity", mode:, currency:, allow_negative: true)
  end

  def fx_revenue(mode, currency)
    check!(currency)
    acct("revenue:fx:#{mode}:#{currency}", name: "FX spread revenue #{currency}", kind: "revenue", mode:, currency:)
  end

  def check!(currency) = CURRENCIES.include?(currency) || raise(ArgumentError, "unsupported currency #{currency}")

  # debits == credits for every currency in the entry (Ledger.post! checks the total).
  def balanced_per_currency?(lines)
    lines.group_by { |l| l.account.currency }.all? do |_, ls|
      ls.select { |l| l.direction == "debit" }.sum(&:amount) == ls.select { |l| l.direction == "credit" }.sum(&:amount)
    end
  end

  # What we owe customers in one foreign currency.
  def liabilities(mode, currency)
    return Account.liabilities_minor(mode) if currency == "PKR"
    Account.where(mode:, kind: "liability", currency:).sum(:balance_minor)
  end

  def fmt(minor, currency = "PKR")
    s =ActiveSupport::NumberHelper.number_to_delimited(format("%.2f", minor.to_i.abs / 100.0))
    "#{'−' if minor.to_i.negative?}#{SYMBOLS.fetch(currency, currency)} #{s}"
  end
end
