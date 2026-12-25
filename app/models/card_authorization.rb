class CardAuthorization < ApplicationRecord
  belongs_to :card
  belongs_to :hold_entry, class_name: "JournalEntry", optional: true
  belongs_to :final_entry, class_name: "JournalEntry", optional: true
  belongs_to :payment_intent, optional: true   # W4: on-us card payment at a QasidPay merchant
  before_validation { self.public_id ||= "auth_#{SecureRandom.alphanumeric(16)}" }
end
