# Chargeback lifecycle: needs_response -> under_review -> won | lost.
# Money: opening moves the disputed amount from the merchant into disputes:holds;
# won returns it to the merchant, lost sends it to the customer (see DisputesService).
class Dispute < ApplicationRecord
  include HasPublicId
  public_id_prefix "dp", 16
  belongs_to :payment_intent
  belongs_to :merchant
  belongs_to :customer, class_name: "User", optional: true
  REASONS = %w[fraudulent product_not_received product_unacceptable duplicate subscription_canceled credit_not_processed general].freeze
  EVIDENCE_FIELDS = %w[product_description customer_communication shipping_tracking refund_policy uncategorized_text].freeze
  FEE = 500_00   # Rs 500 dispute fee, charged only if the merchant loses
  validates :reason, inclusion: { in: REASONS }
  scope :open_disputes, -> { where(status: %w[needs_response under_review]) }

  def open? = %w[needs_response under_review].include?(status)

  def as_api_json
    { id: public_id, object: "dispute", amount: amount_minor, currency: "PKR", reason:, status:, payment_intent: payment_intent.public_id,
      evidence: evidence, evidence_due_by: evidence_due_by.to_i, fee: fee_minor, opened_by:, livemode: mode == "live",
      created: created_at.to_i, closed_at: closed_at&.to_i }
  end
end
