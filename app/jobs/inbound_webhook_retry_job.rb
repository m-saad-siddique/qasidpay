# Safety net for the bank inbox: re-applies callbacks that were stored but not processed.
class InboundWebhookRetryJob < ApplicationJob
  queue_as :default
  def perform
    InboundWebhookProcessor.retry_pending!
    InboundWebhookProcessor.alert_stuck!
  end
end
