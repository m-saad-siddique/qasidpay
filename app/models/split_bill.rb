# One bill, many payers: each share is a PaymentRequest, so paying a share is a
# normal P2P transfer (and "who paid" is just the requests' status).
class SplitBill < ApplicationRecord
  include HasPublicId
  public_id_prefix "split", 14
  belongs_to :creator, class_name: "User"
  has_many :payment_requests
  def collected_minor = payment_requests.select { |r| r.status == "paid" }.sum(&:amount_minor)
end
