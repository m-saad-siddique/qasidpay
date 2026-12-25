class Refund < ApplicationRecord
  belongs_to :payment_intent
  belongs_to :journal_entry, optional: true
  REASONS = %w[requested_by_customer duplicate fraudulent product_not_received other].freeze   # W4
  def as_api_json = { id: public_id, object: "refund", amount: amount_minor, currency: "PKR", status:, reason:, note:,
                      payment_intent: payment_intent.public_id, created: created_at.to_i }
  before_validation { self.public_id ||= "re_#{SecureRandom.alphanumeric(16)}" }
end
