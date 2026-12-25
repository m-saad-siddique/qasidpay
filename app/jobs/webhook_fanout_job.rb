# W3: superseded by the outbox sweeper (OutboxJob -> Outbox.fan_out!). Kept so fan-out
# jobs enqueued before the switch still run; it just triggers a sweep.
class WebhookFanoutJob < ApplicationJob
  queue_as :webhooks
  def perform(_event_id = nil) = Outbox.fan_out!(limit: Event::LEGACY_JOBS ? 1 : Outbox::BATCH)
end
