# A firm FX price, valid for FxService::QUOTE_TTL. Executing it posts ONE journal
# entry that balances in each currency; the quote can be used once (row lock + status).
class FxQuote < ApplicationRecord
  include HasPublicId
  public_id_prefix "quote", 16
  belongs_to :user
  belongs_to :recipient, class_name: "User", optional: true
  def expired? = expires_at <= Time.current
  def as_api_json
    { id: public_id, object: "fx_quote", sell: { currency: sell_currency, amount: sell_minor }, buy: { currency: buy_currency, amount: buy_minor },
      rate:, mid_rate:, spread_bps:, fee: { currency: sell_currency, amount: spread_minor }, expires_at: expires_at.to_i, status:,
      recipient: recipient&.handle, livemode: mode == "live" }
  end
end
