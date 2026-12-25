# W12 x W8: the app's money-out gets the same behavioural score as the web (BehaviourRisk:
# block >= 75, step-up >= 40). The phone has no browser session, so the device stands in for it:
#
#   bot_risk     device risk `medium` (rooted / failed attestation signals) reads like a risky
#                sign-in (40 => "risky_login"); `high` never gets here (money_out_guard! 403s first)
#   new_device   the phone was enrolled < 24 h ago => "new_device" (+ "new_device_new_payee")
#
# Mapping to the mobile protocol (Api::V1::Mobile::BaseController#risk_answer):
#   step_up => 403 presence_required, NOT stored under the Idempotency-Key, so the app retries the
#              SAME key + body with QP-Presence-Signature (which sets step_up_passed)
#   block   => 403 risk_blocked (stored: the same key gives the same answer), RiskAlert + case
# Client hints (behaviour_controller.js) are web-only; the app sends none and is not penalised.
module Mobile
  module MoneyOutRisk
    LOCK_NS = BehaviourRisk::LOCK_NS   # pg_advisory_xact_lock(key1 = this namespace, key2 = user id); the web uses the same lock

    RiskSession = Data.define(:bot_risk, :new_device, :device) do
      def self.for(device)
        new(bot_risk: device.risk_level == "medium" ? 40 : 0, new_device: device.created_at > 1.day.ago, device:)
      end
    end

    module_function

    def context(device:, step_up_passed:, mode:)
      BehaviourRisk.context(channel: "mobile", session: RiskSession.for(device), step_up_passed:, mode:)
    end

    # A shop payment does not lock the payer's wallet before it posts, so the score's velocity /
    # last-hour reads would be check-then-act across parallel requests: one payer's money-out
    # decisions are serialised by a transaction-level advisory lock (PgBouncer-safe; released at commit).
    def serialize!(user) = BehaviourRisk.serialize!(user)
  end
end
