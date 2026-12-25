module Api
  module V1
    # Sandbox time travel for subscriptions (sk_test_ keys only).
    class TestClocksController < BaseController
      before_action :authenticate_merchant!
      before_action { render_error(403, "invalid_request", "test clocks are sandbox-only: use a sk_test_ key") unless @mode == "test" }

      def create
        frozen = params[:frozen_time].present? ? Time.zone.at(Integer(params[:frozen_time])) : Time.current
        render json: @merchant.test_clocks.create!(name: params[:name].to_s[0, 60].presence, frozen_time: frozen).as_api_json, status: 201
      end

      def show = render(json: @merchant.test_clocks.find_by!(public_id: params[:id]).as_api_json)

      def advance
        clock = @merchant.test_clocks.find_by!(public_id: params[:id])
        to = Time.zone.at(Integer(params.require(:frozen_time)))
        n = SubscriptionsService.advance_clock!(clock, to:)
        render json: clock.reload.as_api_json.merge(billing_actions: n)
      rescue SubscriptionsService::Error => e
        render_error(400, "invalid_request", e.message)
      end
    end
  end
end
