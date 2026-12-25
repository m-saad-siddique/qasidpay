module Api
  module V1
    # Separate charges and transfers: the platform moves part of ITS balance to a connected account.
    class ConnectTransfersController < BaseController
      before_action :authenticate_merchant!

      # W8: NOT behaviour-scored (no consumer session): a platform merchant funds its OWN connected
      # accounts (KYB'd, created by the platform); their payouts go through MerchantBreaker + DualControl.
      def create
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          service_result(created: true) do
            dest = @merchant.connected_accounts.find_by!(public_id: params.require(:destination))
            ConnectService.transfer!(platform: @merchant, destination: dest, amount_minor: params.require(:amount), mode: @mode,
                                     description: params[:description].to_s[0, 200].presence).as_api_json
          end
        rescue Ledger::InsufficientFunds
          [402, error_body("invalid_request", "your available balance is too low", code: "balance_insufficient")]
        end
      end

      def index = paginate(ConnectTransfer.where(platform: @merchant, mode: @mode).includes(:destination, :payment_intent)) { _1.as_api_json }
    end
  end
end
