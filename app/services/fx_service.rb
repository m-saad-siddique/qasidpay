# Multi-currency wallets + FX (Wise-style: firm quote, visible fee, mid-market cover).
#
# Rates are sandbox mid-market rates (PKR per 1 unit). Math uses Rational and ends
# in Integer minor units (no Float anywhere).
#   buy    = floor(sell * mid * (1 - spread))          what the customer gets
#   cover  = round(buy / mid)                           what the treasury converts at mid
#   spread = sell - cover                               our revenue, in the sell currency
#
# One journal entry "fx:<quote>", balanced IN EACH currency (Books.balanced_per_currency?):
#   S: Dr wallet:S sell          Cr fx:position:S cover   Cr revenue:fx:S spread
#   S: Dr fx:position:S cover    Cr bank:trust:S cover      (treasury sells S at the partner bank...)
#   D: Dr bank:trust:D buy       Cr fx:position:D buy       (...and buys D: matched principal, position flat)
#   D: Dr fx:position:D buy      Cr wallet:D buy (the sender's, or a recipient's = cross-currency P2P)
# Safeguarding then holds per currency: trust:X >= customer liabilities in X.
module FxService
  Error = Class.new(StandardError)
  QUOTE_TTL = 60.seconds
  SPREAD_BPS = 50          # 0.50 %
  MID_PKR = { "PKR" => Rational(1), "USD" => Rational("280.45"), "AED" => Rational("76.36"), "GBP" => Rational("356.10"),
              "EUR" => Rational("303.20"), "SAR" => Rational("74.78") }.freeze
  module_function

  def mid(sell, buy) = MID_PKR.fetch(sell) / MID_PKR.fetch(buy)     # units of `buy` per 1 `sell`

  def fmt_rate(r) = format("%.6f", r.round(6).to_f).sub(/0+\z/, "").sub(/\.\z/, "")   # display only

  def quote!(user:, mode:, sell_currency:, buy_currency:, sell_minor:, recipient: nil)
    Books.check!(sell_currency); Books.check!(buy_currency)
    raise Error, "pick two different currencies" if sell_currency == buy_currency && recipient.nil?
    raise Error, "complete KYC to convert money" if user.kyc_tier.zero?
    sell = MinorUnits.parse!(sell_minor)
    raise Error, "amount must be at least 1.00" if sell < 100
    m = mid(sell_currency, buy_currency)
    spread = sell_currency == buy_currency ? 0 : SPREAD_BPS
    buy = (sell * m * (10_000 - spread) / 10_000).floor
    raise Error, "amount too small to convert" if buy < 1
    cover = (buy / m).round
    cover = sell if cover > sell
    FxQuote.create!(user:, recipient:, mode:, sell_currency:, buy_currency:, sell_minor: sell, buy_minor: buy, cover_minor: cover,
      spread_minor: sell - cover, rate: fmt_rate(m * (10_000 - spread) / 10_000), mid_rate: fmt_rate(m), spread_bps: spread,
      expires_at: QUOTE_TTL.from_now)
  end

  # Idempotent: executing an already-used quote returns it (same entry), never twice.
  # W8: raised when the behaviour score refuses a cross-currency send to another person.
  class RiskRefused < Error
    attr_reader :code
    def initialize(code, msg) = (@code = code; super(msg))
  end

  # The PKR value of a quote's sell side (step-up threshold, behaviour score).
  def pkr_value(quote) = quote.sell_currency == "PKR" ? quote.sell_minor : (quote.sell_minor * MID_PKR.fetch(quote.sell_currency)).to_i

  # `context`: the web caller's BehaviourRisk context (W8). A send to ANOTHER person is scored like a
  # P2P transfer (its PKR value), under the payer's money-out lock; converting between your own
  # wallets is not money-out and is not scored. A refusal is returned out of the savepoint (its
  # RiskAlert commits) and raised as RiskRefused.
  def execute!(quote:, user:, context: nil)
    res = FxQuote.transaction(requires_new: true) do
      quote.lock!
      raise Error, "this quote belongs to someone else" unless quote.user_id == user.id
      return quote if quote.status == "used"
      raise Error, "quote expired - get a new rate" if quote.expired?
      raise Error, "your account is frozen" if user.frozen_account?
      if quote.recipient && context
        BehaviourRisk.serialize!(user)
        risk = RiskEngine.assess_behaviour(sender: user, recipient: quote.recipient, amount_minor: pkr_value(quote), context:)
        next risk if %i[block step_up].include?(risk.action)
      end
      s, d, mode = quote.sell_currency, quote.buy_currency, quote.mode
      to_user = quote.recipient || user
      lines = if s == d
        [Ledger.debit(Books.wallet(user, mode, s), quote.sell_minor), Ledger.credit(Books.wallet(to_user, mode, d), quote.buy_minor)]
      else
        [Ledger.debit(Books.wallet(user, mode, s), quote.sell_minor),
         Ledger.credit(Books.fx_position(mode, s), quote.cover_minor),
         (Ledger.credit(Books.fx_revenue(mode, s), quote.spread_minor) if quote.spread_minor.positive?),
         Ledger.debit(Books.fx_position(mode, s), quote.cover_minor), Ledger.credit(Books.trust(mode, s), quote.cover_minor),
         Ledger.debit(Books.trust(mode, d), quote.buy_minor), Ledger.credit(Books.fx_position(mode, d), quote.buy_minor),
         Ledger.debit(Books.fx_position(mode, d), quote.buy_minor), Ledger.credit(Books.wallet(to_user, mode, d), quote.buy_minor)].compact
      end
      raise Ledger::Unbalanced, "FX entry not balanced per currency" unless Books.balanced_per_currency?(lines)
      entry = Ledger.post!(kind: quote.recipient ? "fx_transfer" : "fx_conversion", mode:, reference: "fx:#{quote.public_id}",
        description: quote.recipient ? "#{user.first_name} → #{to_user.first_name} · #{Books.fmt(quote.buy_minor, d)}" : "Converted #{s} → #{d}",
        metadata: { quote: quote.public_id, rate: quote.rate, mid: quote.mid_rate, sell: [s, quote.sell_minor], buy: [d, quote.buy_minor] }, lines:)
      quote.update!(status: "used", used_at: Time.current, journal_entry_id: entry.id)
      quote
    end
    if res.is_a?(RiskEngine::Decision)
      raise RiskRefused.new("step_up_required", res.message) if res.action == :step_up
      raise RiskRefused.new("risk_#{res.rule}", "Blocked by risk check: #{res.message}")
    end
    Notification.notify!(res.recipient, "transfer", "#{user.first_name} sent you #{Books.fmt(res.buy_minor, res.buy_currency)}", "Cross-currency transfer") if res.recipient
    res
  rescue Ledger::InsufficientFunds
    raise Error, "not enough #{quote.sell_currency} balance"
  end

  def balances(user, mode)
    Books::CURRENCIES.to_h { |c| [c, c == "PKR" ? user.wallet(mode).balance_minor : Account.find_by(code: "wallet:#{user.id}:#{mode}:#{c}")&.balance_minor.to_i] }
  end
end
