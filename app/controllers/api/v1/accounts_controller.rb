module Api
  module V1
    # Connect: a platform creates connected (sub-)merchant accounts it can route charges to.
    class AccountsController < BaseController
      before_action :authenticate_merchant!

      def create
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          service_result(created: true) do
            ConnectService.create_account!(platform: @merchant, name: params.require(:name).to_s[0, 80], email: params[:email].to_s[0, 120].presence,
                                           settlement_iban: params[:settlement_iban].to_s[0, 34].presence, mcc: params[:mcc].presence || "5999", mode: @mode).as_api_json
          end
        end
      end

      def show = render(json: scope.find_by!(public_id: params[:id]).as_api_json)
      def index = paginate(scope) { _1.as_api_json }

      private def scope = @merchant.connected_accounts
    end
  end
end
