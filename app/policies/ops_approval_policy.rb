# Maker-checker: any ops user may request; only a DIFFERENT ops user may decide (the DB
# CHECK and MakerChecker enforce it too - defence in depth).
class OpsApprovalPolicy < ApplicationPolicy
  def create? = user&.ops?
  def approve? = user&.ops? && record.requested_by_id != user.id && record.status == "pending"
  def reject? = approve?
end
