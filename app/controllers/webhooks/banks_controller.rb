# Inbound callbacks from the bank.
#  1. verify HMAC signature + timestamp (forged / replayed calls rejected)
#  2. store the event once in the inbox (UNIQUE index; committed on its own, so it
#     is durable before we try to apply it) - duplicates are acknowledged with 200
#  3. apply it: status change + "processed" mark in ONE transaction. If that fails
#     the row stays unprocessed and InboundWebhookRetryJob re-applies it.
module Webhooks
  class BanksController < ActionController::API
    def create
      raw = request.raw_post
      unless BankClient.valid_signature?(request.headers["X-Bank-Signature"], raw)
        return render json: { error: "bad signature" }, status: 401
      end
      payload = JSON.parse(raw)
      payload.fetch("data").fetch("external_ref")
      inserted = InboundWebhook.insert_all([{ provider: "banksim", external_id: payload.fetch("id"), payload:,
                                              created_at: Time.current, updated_at: Time.current }],
                                           unique_by: %i[provider external_id], returning: %w[id])
      return render json: { received: true, duplicate: true } if inserted.rows.empty?

      result = InboundWebhookProcessor.process!(inserted.rows.first.first)
      # Stored = accepted. Even if applying failed, the bank must not need to resend.
      render json: { received: true, result: }
    rescue JSON::ParserError, KeyError, TypeError, NoMethodError
      render json: { error: "malformed" }, status: 400
    end
  end
end
