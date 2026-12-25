# Requests are shared by link (the token is the capability): anyone signed in may open and
# pay one - except their own; only the addressed payer may decline it.
class PaymentRequestPolicy < ApplicationPolicy
  def show? = user.present?
  def pay? = user.present? && record.requester_id != user.id && record.status == "open"
  def decline? = user.present? && record.payer_id == user.id && record.status == "open"
end
