# Fraud/AML case in the ops queue. Actions: freeze, release, file STR (suspicious
# transaction report to the FMU - simulated goAML reference), close.
class RiskCase < ApplicationRecord
  include HasPublicId
  public_id_prefix "case", 14
  belongs_to :user, optional: true
  belongs_to :merchant, optional: true
  belongs_to :assigned_to, class_name: "User", optional: true
  has_many :risk_alerts
  scope :active, -> { where(status: %w[open frozen]) }
  def subject_label = user ? user.email_address : merchant&.name
end
