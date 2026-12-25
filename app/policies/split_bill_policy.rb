# A split bill is visible to whoever created it and to the people asked to pay a share.
class SplitBillPolicy < ApplicationPolicy
  def show? = user.present? && (record.creator_id == user.id || record.payment_requests.exists?(payer_id: user.id))
end
