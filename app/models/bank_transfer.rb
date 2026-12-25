class BankTransfer < ApplicationRecord
  belongs_to :user, optional: true
  belongs_to :merchant, optional: true
  belongs_to :journal_entry, optional: true
  belongs_to :completion_entry, class_name: "JournalEntry", optional: true
  belongs_to :beneficiary, optional: true   # W4: Raast transfer
  def as_api_json = { id: public_id, object: "payout", amount: amount_minor, fee: fee_minor, method: kind == "instant_payout" ? "instant" : "standard",
                      status:, destination: iban_masked, failure_reason:, livemode: mode == "live", created: created_at.to_i }
  before_validation { self.public_id ||= "bt_#{SecureRandom.alphanumeric(16)}" }
end
