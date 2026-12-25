# W8 bots: one posting that touched a canary account (written by the DB trigger, never by the app).
# Append-only (trigger): only alerted_at / acknowledged_* / note may change, rows are never deleted.
class CanaryHit < ApplicationRecord
  belongs_to :account
  scope :unacknowledged, -> { where(acknowledged_at: nil) }

  def acknowledge!(by:, note:)
    raise ArgumentError, "a note is required" if note.blank?
    update_columns(acknowledged_at: Time.current, acknowledged_by_id: by&.id, note: note.to_s[0, 300])
    AuditLog.record!("security.canary_acknowledged", subject: "canary_hit:#{id}", user: by, note: note.to_s[0, 300])
  end
end
