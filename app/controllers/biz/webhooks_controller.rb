module Biz
  class WebhooksController < BaseController
    OVERLAPS = { "0" => 0.hours, "1" => 1.hour, "24" => 24.hours, "72" => 72.hours }.freeze

    # W6: Live and Sandbox endpoints are separate (as in Stripe's test mode): each mode shows
    # only its own endpoints and deliveries. Archived endpoints are hidden.
    def index
      @endpoints = merchant.webhook_endpoints.where(mode: current_mode, archived_at: nil).order(id: :desc)
      # by endpoint id: index (webhook_endpoint_id, id) -> "latest 20" without scanning other modes' rows
      ids = merchant.webhook_endpoints.where(mode: current_mode).ids
      @deliveries = WebhookDelivery.where(webhook_endpoint_id: ids).includes(:event).order(id: :desc).limit(20)
    end

    # "Delete endpoint": archive it. It never receives another event; the row and its delivery
    # history stay (foreign keys, audit). Pending deliveries are dropped by the sender
    # (a disabled endpoint is skipped by Outbox).
    def destroy
      ep = policy_scope(WebhookEndpoint).where(archived_at: nil).find(params[:id])
      ep.update!(enabled: false, archived_at: Time.current, disabled_reason: "archived by merchant")
      AuditLog.record!("webhook_endpoint.archived", subject: ep.url, endpoint_id: ep.id)
      redirect_to biz_webhooks_path, notice: "Endpoint removed. It will not receive events any more."
    end

    def create
      ep = merchant.webhook_endpoints.create(url: params[:url], mode: current_mode)
      if ep.persisted?
        AuditLog.record!("webhook_endpoint.created", subject: ep.url, endpoint_id: ep.id)
        flash[:raw_secret] = ep.secret     # shown once
        redirect_to biz_webhooks_path, notice: "Endpoint added."
      else
        redirect_to biz_webhooks_path, alert: "Endpoint refused: #{ep.errors.full_messages.to_sentence}"
      end
    end

    def rotate_secret
      ep = policy_scope(WebhookEndpoint).where(archived_at: nil).find(params[:id])
      overlap = OVERLAPS.fetch(params[:overlap].to_s, 24.hours)
      flash[:raw_secret] = ep.rotate_secret!(overlap:)
      AuditLog.record!("webhook_endpoint.secret_rotated", subject: ep.url, endpoint_id: ep.id, overlap_hours: (overlap / 3600).to_i)
      redirect_to biz_webhooks_path, notice: overlap.positive? ? "New secret active. The old one keeps signing for #{(overlap / 3600).to_i} h." : "New secret active. The old one stopped immediately."
    end
  end
end
