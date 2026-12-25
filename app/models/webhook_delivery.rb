class WebhookDelivery < ApplicationRecord
  belongs_to :event
  belongs_to :webhook_endpoint
  MAX_ATTEMPTS = 8
  # 30s, 1m, 2m, 4m ... with jitter, so a recovering endpoint is not stampeded.
  def backoff = (30 * 2**attempts + rand(0..15)).seconds
end
