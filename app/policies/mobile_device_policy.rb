# W12: a mobile device is visible to, and revocable by, its owner only (someone else's device = 404).
class MobileDevicePolicy < ApplicationPolicy
  def index? = user.present?
  def show? = owner?
  def destroy? = owner?

  private def owner? = user.present? && record.user_id == user.id

  class Scope < ApplicationPolicy::Scope
    def resolve = user ? scope.where(user_id: user.id) : scope.none
  end
end
