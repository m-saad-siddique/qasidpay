class BillPayment < ApplicationRecord
  include HasPublicId
  public_id_prefix "bill", 14
  belongs_to :user
  belongs_to :bank_transfer, optional: true
end
