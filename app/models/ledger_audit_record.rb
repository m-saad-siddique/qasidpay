# W8 layers: one keyed MAC per journal entry, written in the SAME transaction (see LedgerAudit).
# Append-only (DB trigger + INSERT-only grant).
class LedgerAuditRecord < ApplicationRecord
  self.ignored_columns += ["txid"]   # xid8: used only inside SQL (commit-safe horizon)
  belongs_to :journal_entry
  def readonly? = persisted?
end
