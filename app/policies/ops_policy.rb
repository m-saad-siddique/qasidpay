# Headless: ops console (was require_ops!).
class OpsPolicy < ApplicationPolicy
  def access? = user.present? && user.ops?
end
