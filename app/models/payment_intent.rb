# A merchant's request to be paid. Explicit state machine; every transition is
# done under a row lock so two "confirm" calls can never both succeed.
class PaymentIntent < ApplicationRecord
  belongs_to :merchant
  belongs_to :customer, class_name: "User", optional: true
  belongs_to :journal_entry, optional: true
  belongs_to :settlement_entry, class_name: "JournalEntry", optional: true   # instant settlement leg (W2)
  has_many :chain_settlements, class_name: "Chain::Settlement"
  has_many :refunds
  # W4
  belongs_to :payment_link, optional: true
  belongs_to :transfer_destination, class_name: "Merchant", optional: true
  belongs_to :card, optional: true
  belongs_to :invoice, optional: true
  has_many :disputes
  has_one :connect_transfer

  TRANSITIONS = {
    "requires_payment"   => %w[processing canceled failed requires_action],
    "requires_action"    => %w[processing requires_payment canceled],      # W4: 3-D Secure challenge pending
    "processing"         => %w[succeeded failed requires_capture],
    "requires_capture"   => %w[succeeded canceled],                       # W4: manual capture (auth only)
    "succeeded"          => %w[partially_refunded refunded],
    "partially_refunded" => %w[partially_refunded refunded],
    "failed"             => %w[requires_payment],
    "canceled"           => [], "refunded" => []
  }.freeze

  before_validation { self.public_id ||= "pi_#{SecureRandom.alphanumeric(20)}" }

  def transition!(to)
    raise InvalidTransition, "#{status} -> #{to}" unless TRANSITIONS.fetch(status).include?(to)
    self.status = to
  end

  class InvalidTransition < StandardError; end

  def self.issue_secret
    raw = "#{SecureRandom.alphanumeric(24)}"
    [raw, OpenSSL::Digest::SHA256.hexdigest(raw)]
  end

  def secret_matches?(raw)
    raw.present? && ActiveSupport::SecurityUtils.secure_compare(OpenSSL::Digest::SHA256.hexdigest(raw), client_secret_digest)
  end

  def as_api_json
    { id: public_id, object: "payment_intent", amount: amount_minor, currency: currency, status:, fee: fee_minor,
      amount_refunded: refunded_minor, description:, livemode: mode == "live", metadata:,
      created: created_at.to_i, succeeded_at: succeeded_at&.to_i, failure_code: }
      .merge(w4_api_fields)
      .merge(settlement_state ? { settlement: settlement_api_json } : {})
  end

  # Instant settlement + its QasidChain receipt (W2). Final = in a QBFT block.
  def settlement_api_json
    leg = chain_settlements.select { |l| l.kind == "instant" }.max_by(&:id)
    { status: settlement_state, settled_at: settled_at&.iso8601(3),
      chain: leg && { status: leg.status == "confirmed" ? "final" : leg.status, ref: "0x#{leg.ref_hash}",
                      tx: leg.chain_tx&.tx_hash, block: leg.chain_tx&.block_number, finality_ms: leg.finality_ms } }
  end

  # W4 fields (absent keys = not applicable, like Stripe's optional fields)
  def w4_api_fields
    { capture_method:, amount_capturable: amount_capturable_minor, amount_received: amount_received_minor,
      capture_before: capture_before&.to_i, application_fee_amount: (application_fee_minor if application_fee_minor.positive?),
      transfer_data: transfer_destination && { destination: transfer_destination.public_id }, payment_method_type: payment_method,
      payment_link: payment_link&.public_id, invoice: invoice&.public_id }.compact
  end

  def amount_received_minor = %w[succeeded partially_refunded refunded].include?(status) ? amount_minor : 0
  def open_dispute = disputes.detect(&:open?)
  def refundable_minor = amount_minor - refunded_minor
end
