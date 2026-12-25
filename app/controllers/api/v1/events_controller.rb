module Api
  module V1
    # The event log behind webhooks: list, fetch, and replay to your endpoints
    # (e.g. after an outage on your side). Replay re-sends the SAME event id, so a
    # receiver that dedupes by event id stays correct.
    class EventsController < BaseController
      before_action :authenticate_merchant!

      def index
        rel = scope
        rel = rel.where(event_type: params[:type]) if params[:type].present?
        rel = rel.where("created_at >= ?", Time.zone.at(Integer(params[:created_gte]))) if params[:created_gte].present?
        paginate(rel) { serialize(_1) }
      end

      def show = render(json: serialize(scope.find_by!(public_id: params[:id])))

      def replay
        ev = scope.find_by!(public_id: params[:id])
        n = 0
        @merchant.webhook_endpoints.where(mode: @mode, enabled: true).find_each do |ep|
          d = WebhookDelivery.create_or_find_by!(event: ev, webhook_endpoint: ep) { _1.next_attempt_at = Time.current }
          # back into the endpoint's ordered queue; the outbox sweeper sends it within ~100 ms (W3)
          d.update!(status: "pending", attempts: 0, next_attempt_at: Time.current, last_error: nil, locked_until: nil)
          n += 1
        end
        AuditLog.record!("api.event_replayed", subject: ev.public_id, user: nil, merchant_id: @merchant.id, endpoints: n)
        render json: serialize(ev).merge(replayed_to: n), status: 202
      end

      private

      def scope = Event.where(merchant: @merchant, mode: @mode)
      def serialize(e) = { id: e.public_id, object: "event", type: e.event_type, data: { object: e.payload["data"] }, livemode: e.mode == "live", created: e.created_at.to_i }
    end
  end
end
