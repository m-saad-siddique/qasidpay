class LedgerBlock < ApplicationRecord
  has_many :journal_entries
  GENESIS = "0" * 64
  def readonly? = persisted?
end
