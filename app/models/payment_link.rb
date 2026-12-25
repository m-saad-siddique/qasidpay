# A shareable link to pay a merchant: fixed or open amount, optional expiry,
# single- or multi-use. Each visit creates a fresh PaymentIntent; a USE is counted
# only when a payment succeeds (under the link's row lock + DB CHECK uses_count <= max_uses).
class PaymentLink < ApplicationRecord
  include HasPublicId
  public_id_prefix "plink", 16
  belongs_to :merchant
  has_many :payment_intents
  validates :description, presence: true, length: { maximum: 200 }
  validates :mode, inclusion: { in: Account::MODES }
  validates :capture_method, inclusion: { in: %w[automatic manual] }
  validates :amount_minor, numericality: { greater_than_or_equal_to: 100, less_than_or_equal_to: 100_000_000 }, allow_nil: true

  def open_amount? = amount_minor.nil?
  def single_use? = max_uses == 1
  def expired? = expires_at.present? && expires_at <= Time.current
  def usable? = status == "active" && !expired? && (max_uses.nil? || uses_count < max_uses)

  def state
    return "expired" if status == "active" && expired?
    status
  end

  def as_api_json
    { id: public_id, object: "payment_link", url: Rails.application.routes.url_helpers.payment_link_page_path(public_id),
      amount: amount_minor, currency:, description:, active: usable?, status: state, single_use: single_use?,
      max_uses:, uses: uses_count, capture_method:, expires_at: expires_at&.to_i, livemode: mode == "live", created: created_at.to_i }
  end
end
