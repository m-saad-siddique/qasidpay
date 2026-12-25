# One signed attempt of one delivery (at-least-once: merchants dedupe on event id).
# Every attempt goes through SafeHttp: the URL is re-vetted and the vetted IP pinned.
# W3: normal traffic no longer uses this job - OutboxJob/WebhookEndpointJob deliver each
# endpoint's queue in order and schedule retries via next_attempt_at. Kept for jobs that
# were already enqueued before the switch and for direct use.
class WebhookDeliveryJob < ApplicationJob
  queue_as :webhooks

  def perform(delivery_id)
    d = WebhookDelivery.find(delivery_id)
    return if d.status != "pending" || d.attempts >= WebhookDelivery::MAX_ATTEMPTS
    Outbox.attempt!(d)
  end
end
