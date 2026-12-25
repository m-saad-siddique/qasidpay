# W3: drains ONE endpoint's webhook queue: in order per object (see Outbox.claim_next!),
# up to Outbox::RUNNERS runners per endpoint in parallel (extra enqueues are discarded).
class WebhookEndpointJob < ApplicationJob
  queue_as :webhooks
  limits_concurrency to: Outbox::RUNNERS, key: ->(endpoint_id) { "webhook-endpoint-#{endpoint_id}" }, duration: 2.minutes, on_conflict: :discard

  def perform(endpoint_id) = Outbox.drain_endpoint!(endpoint_id)
end
