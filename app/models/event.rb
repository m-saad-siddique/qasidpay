# Outbox. Created inside the same DB transaction as the business change.
class Event < ApplicationRecord
  belongs_to :merchant, optional: true
  has_many :webhook_deliveries
  before_validation { self.public_id ||= "evt_#{SecureRandom.alphanumeric(18)}" }

  # W3: no job per event. Outbox.fan_out! (OutboxJob) sweeps rows with
  # fanned_out_at IS NULL in batches and creates their webhook deliveries.
  scope :unfanned, -> { where(fanned_out_at: nil) }

  # A/B switch for benchmarks only (OUTBOX_LEGACY_JOBS=1): the pre-W3 behaviour, one
  # fan-out job per event. The sweeper still handles everything else.
  LEGACY_JOBS = ENV["OUTBOX_LEGACY_JOBS"] == "1"
  after_create_commit(if: -> { LEGACY_JOBS }) { WebhookFanoutJob.perform_later(id) }

  def self.emit!(type, mode:, merchant: nil, data:)
    create!(event_type: type, mode:, merchant:, payload: { type:, data: }, created_at: Time.current, trace_context: Tracing.current_context)
  end
end
