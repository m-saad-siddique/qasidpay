module Api
  module V1
    class PayoutsController < BaseController
      before_action :authenticate_merchant!

      # method: standard (free, next batch) | instant (fee, Raast now)
      # W8: NOT behaviour-scored (no consumer session): merchant payout to its own verified account,
      # guarded by MerchantBreaker + DualControl. See biz/payouts_controller.rb.
      def create
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          service_result(created: true) do
            PayoutsService.create!(merchant: @merchant, mode: @mode, amount_minor: params.require(:amount), method: params[:method].presence || "standard").as_api_json
          end
        end
      end

      def show = render(json: scope.find_by!(public_id: params[:id]).as_api_json)
      def index = paginate(scope) { _1.as_api_json }

      private def scope = BankTransfer.where(merchant: @merchant, mode: @mode, direction: "outbound")
    end
  end
end
