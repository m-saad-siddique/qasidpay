# W8 layers: a signed link of the audit hash chain (see LedgerAudit). Append-only.
class LedgerAuditSeal < ApplicationRecord
  def readonly? = persisted?
  def anchor_label = "#{seq}:#{head}"
end
