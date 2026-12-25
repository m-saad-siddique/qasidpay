# A transfer receipt is visible to its sender and its recipient only.
class TransferPolicy < ApplicationPolicy
  def show? = user.present? && [record.sender_id, record.recipient_id].include?(user.id)

  class Scope < ApplicationPolicy::Scope
    def resolve = user ? scope.where("sender_id = :u OR recipient_id = :u", u: user.id) : scope.none
  end
end
