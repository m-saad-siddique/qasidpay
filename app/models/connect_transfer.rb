# Money moved from a platform's balance to one of its connected sub-merchants.
class ConnectTransfer < ApplicationRecord
  include HasPublicId
  public_id_prefix "ctr", 16
  belongs_to :platform, class_name: "Merchant"
  belongs_to :destination, class_name: "Merchant"
  belongs_to :payment_intent, optional: true

  def as_api_json
    { id: public_id, object: "transfer", amount: amount_minor, amount_reversed: reversed_minor, currency: "PKR",
      destination: destination.public_id, source_transaction: payment_intent&.public_id, description:,
      livemode: mode == "live", created: created_at.to_i }
  end
end
