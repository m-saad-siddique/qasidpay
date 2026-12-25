class SettlementBatch < ApplicationRecord
  belongs_to :merchant
  belongs_to :bank_transfer, optional: true
end
