# A saved payment method: the customer's consent that ONE merchant may pull up to
# max_amount from their wallet per charge (a wallet "direct debit mandate").
# Revocable at any time by the customer; every pull checks it under lock.
class Mandate < ApplicationRecord
  include HasPublicId
  public_id_prefix "mdt", 16
  belongs_to :user
  belongs_to :merchant
  has_many :subscriptions
  def active? = status == "active"
  def revoke! = update!(status: "revoked", revoked_at: Time.current)

  def as_api_json
    { id: public_id, object: "mandate", status:, max_amount: max_amount_minor, customer: user.handle, consented_at: consented_at.to_i,
      livemode: mode == "live" }
  end
end
