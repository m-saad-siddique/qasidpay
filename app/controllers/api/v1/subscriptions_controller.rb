module Api
  module V1
    # Customers subscribe on the hosted page (/s/<plan>) where they sign the wallet
    # mandate; merchants read and cancel.
    class SubscriptionsController < BaseController
      before_action :authenticate_merchant!

      def show = render(json: scope.find_by!(public_id: params[:id]).as_api_json)
      def index = paginate(params[:status].present? ? scope.where(status: params[:status]) : scope) { _1.as_api_json }

      def cancel
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          service_result { SubscriptionsService.cancel!(scope.find_by!(public_id: params[:id]), at_period_end: params[:at_period_end].to_s == "true").as_api_json }
        end
      end

      private def scope = @merchant.subscriptions.where(mode: @mode).includes(:plan, :user, :test_clock, :mandate)
    end
  end
end
