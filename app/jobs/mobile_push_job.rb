# W12: sweep new notifications into mobile pushes (sandbox inbox / FCM / APNs) every 5 s in batches -
# never one job per notification (W3 rule). Also purges the signed-request nonce cache.
class MobilePushJob < ApplicationJob
  queue_as :webhooks

  def perform
    n = Mobile::Push.sweep!
    purged = Mobile::Signature.purge_nonces!
    Rails.logger.info("[mobile-push] queued=#{n} nonces_purged=#{purged}") if n.positive? || purged.positive?
  end
end
