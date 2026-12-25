class PaymentRequest < ApplicationRecord
  belongs_to :requester, class_name: "User"
  belongs_to :payer, class_name: "User", optional: true
  belongs_to :transfer, optional: true
  belongs_to :split_bill, optional: true   # W4
  before_validation on: :create do
    self.token ||= SecureRandom.urlsafe_base64(18)
    self.expires_at ||= 7.days.from_now
  end
  scope :open_for, ->(user) { where(payer: user, status: "open").where("expires_at > ?", Time.current) }
  def payable? = status == "open" && expires_at.future?
end
