# Ops work risk cases, but never a case about themselves (or their own merchant).
class RiskCasePolicy < ApplicationPolicy
  def show? = user&.ops?
  def act? = user&.ops? && record.user_id != user.id && (record.merchant_id.nil? || record.merchant&.user_id != user.id)
end
