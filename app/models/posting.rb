class Posting < ApplicationRecord
  belongs_to :journal_entry
  belongs_to :account
  self.ignored_columns += ["txid"]   # xid8 stamped by a DB trigger; read only by BalanceCheckpoint SQL (W3)
  def readonly? = persisted?
end
