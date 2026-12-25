class RiskAlert < ApplicationRecord
  belongs_to :user, optional: true
  belongs_to :merchant, optional: true     # W4
  belongs_to :risk_case, optional: true    # W4
end
