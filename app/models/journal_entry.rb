class JournalEntry < ApplicationRecord
  has_many :postings
  has_one :ledger_audit_record   # W8 layers: the signed write-ahead audit row (LedgerAudit)
  belongs_to :ledger_block, optional: true

  def readonly? = persisted?   # sealing uses update_all, guarded by a DB trigger

  def lines_for_hash = postings.map { |p| [p.account_id, p.direction, p.amount_minor, p.currency] }.sort

  # Canonical bytes -> SHA-256. The same function is used when writing and when
  # verifying, so any change to a posting changes the hash.
  def self.compute_hash(kind:, mode:, reference:, created_at:, lines:)
    canonical = JSON.generate([kind, mode, reference, created_at.utc.iso8601(6), lines.sort])
    OpenSSL::Digest::SHA256.hexdigest(canonical)
  end

  def recomputed_hash
    self.class.compute_hash(kind:, mode:, reference:, created_at:, lines: lines_for_hash)
  end
end
