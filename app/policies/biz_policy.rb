# Headless: may this user open the merchant console at all? (was require_merchant!)
class BizPolicy < ApplicationPolicy
  def access? = user.present? && !user.closed? && user.merchant.present?
end
