# Hash-chained audit trail: each row stores the hash of the previous row.
class AuditLog < ApplicationRecord
  belongs_to :user, optional: true
  def readonly? = persisted?

  def self.record!(action, subject: nil, user: Current.user, **details)
    transaction do
      connection.execute("SELECT pg_advisory_xact_lock(#{LOCK_KEY})")   # one writer at a time => a straight chain
      prev = order(id: :desc).limit(1).pick(:row_hash) || LedgerBlock::GENESIS
      now = Time.current
      body = JSON.generate([prev, user&.id, action, subject&.to_s, Current.ip_address, details, now.utc.iso8601(6)])
      row = create!(user:, action:, subject: subject&.to_s, ip_address: Current.ip_address, details:,
                    prev_hash: prev, row_hash: OpenSSL::Digest::SHA256.hexdigest(body), created_at: now)
      # W6: every audited security/ops action is also a structured event (ids only, no subject/details: may hold PII).
      StructuredEvents.emit("audit.#{action}", audit_id: row.id, user_id: user&.id)
      row
    end
  end
  LOCK_KEY = 7_001
end
