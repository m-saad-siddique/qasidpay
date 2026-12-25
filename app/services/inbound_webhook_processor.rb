# Applies a stored bank callback. The inbox row is written (and committed) FIRST by
# the webhook controller; applying it and marking it processed then happen in ONE
# transaction - either both commit or neither does. A row that is not processed
# (crash, deploy, DB blip, or a callback that raced ahead of our own record) stays
# in the inbox and InboundWebhookRetryJob tries again. Nothing is ever lost, and
# BankingService.apply_bank_status! is idempotent, so a retry can't double-apply.
module InboundWebhookProcessor
  MAX_ATTEMPTS = 20
  RETRY_AFTER = 10.seconds
  module_function

  def process!(id)
    InboundWebhook.transaction do
      row = InboundWebhook.lock("FOR UPDATE SKIP LOCKED").find_by(id:, processed_at: nil) or return :skipped
      data = row.payload.fetch("data")
      result = BankingService.apply_bank_status!(external_ref: data.fetch("external_ref"), status: data.fetch("status"), reason: data["reason"])
      if result == :unknown
        # callback beat us to it (we haven't stored the bank's ref yet): keep it for a retry
        row.update_columns(attempts: row.attempts + 1, last_error: "unknown external_ref (will retry)", updated_at: Time.current)
      else
        row.update_columns(processed_at: Time.current, attempts: row.attempts + 1, last_error: nil, updated_at: Time.current)
      end
      result
    end
  rescue ActiveRecord::ActiveRecordError, KeyError, BankingService::Error, Ledger::Error => e
    InboundWebhook.where(id:).update_all(["attempts = attempts + 1, last_error = ?, updated_at = ?", "#{e.class}: #{e.message}"[0, 250], Time.current])
    :error
  end

  def retry_pending!(limit: 200)
    InboundWebhook.where(processed_at: nil).where("updated_at < ?", RETRY_AFTER.ago).where("attempts < ?", MAX_ATTEMPTS)
                  .order(:id).limit(limit).pluck(:id).index_with { |id| process!(id) }
  end

  # Rows that keep failing are a human problem: raise one ops alert per row.
  def alert_stuck!
    InboundWebhook.where(processed_at: nil).where("attempts >= ?", MAX_ATTEMPTS).find_each do |row|
      OpsAlerts.raise!("bank_inbox_stuck", key: row.id, message: "Bank callback #{row.external_id} failed #{row.attempts}x: #{row.last_error}")
    end
  end
end
