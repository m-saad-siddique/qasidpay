module Biz
  class ApiKeysController < BaseController
    ROLL_HOURS = [0, 1, 24, 72, 168].freeze

    def index = @keys = merchant.api_keys.order(id: :desc)

    def create
      key, @raw = ApiKey.issue!(merchant:, mode: params[:mode].presence_in(%w[test live]) || "test")
      AuditLog.record!("api_key.created", subject: key.prefix)
      flash[:raw_key] = @raw          # shown exactly once, never stored
      redirect_to biz_api_keys_path
    end

    # Roll: a new key now, the old one keeps working for N hours so deploys can catch up.
    def roll
      old = policy_scope(ApiKey).active.find(params[:id])
      hours = params[:hours].to_i.clamp(0, 168)
      hours = 24 unless ROLL_HOURS.include?(hours)
      key, raw = old.roll!(expires_in: hours.hours)
      AuditLog.record!("api_key.rolled", subject: old.prefix, new_key: key.prefix, old_expires_in_h: hours)
      flash[:raw_key] = raw
      redirect_to biz_api_keys_path, notice: hours.zero? ? "Key rolled; the old key stopped working now." : "Key rolled; the old key stops working in #{hours} h."
    end

    # W8 bots: per-key request signing (RequestSignature). The signing secret is shown once.
    def signing
      key = policy_scope(ApiKey).active.find(params[:id])
      flash[:raw_signing_secret] = key.enable_signing!(require: params[:require] == "1")
      AuditLog.record!("api_key.signing_enabled", subject: key.prefix, required: key.require_signature)
      redirect_to biz_api_keys_path, notice: "Request signing enabled for #{key.prefix}."
    end

    def require_signing
      on = params[:on] == "1"
      if on && merchant.api_keys.active.where(signing_secret: nil).exists?
        return redirect_to(biz_api_keys_path, alert: "Enable signing on every active key first (or revoke the unused ones).")
      end
      merchant.update!(require_signed_requests: on)
      AuditLog.record!("merchant.require_signed_requests", subject: merchant.public_id, on:)
      redirect_to biz_api_keys_path, notice: on ? "Every API request must now be signed." : "Unsigned requests are accepted again."
    end

    def destroy
      key = policy_scope(ApiKey).find(params[:id])
      key.revoke!
      AuditLog.record!("api_key.revoked", subject: key.prefix)
      redirect_to biz_api_keys_path, notice: "Key revoked."
    end
  end
end
