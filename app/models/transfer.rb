class Transfer < ApplicationRecord
  belongs_to :sender, class_name: "User"
  belongs_to :recipient, class_name: "User"
  belongs_to :journal_entry, optional: true
  before_validation { self.public_id ||= self.class.new_public_id }
  def self.new_public_id = "tr_#{SecureRandom.alphanumeric(16)}"
end
