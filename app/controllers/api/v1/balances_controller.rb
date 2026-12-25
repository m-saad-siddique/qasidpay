module Api
  module V1
    class BalancesController < BaseController
      def show
        if bearer.to_s.start_with?("sk_")
          authenticate_merchant!
          return if performed?
          render json: { object: "balance", livemode: @mode == "live", pending: @merchant.pending_account(@mode).current_balance_minor, currency: "PKR" }
        else
          authenticate_user!
          return if performed?
          mode = params[:mode] == "test" ? "test" : "live"
          render json: { object: "balance", available: @user.wallet(mode).reload.balance_minor, currency: "PKR", livemode: mode == "live" }
        end
      end
    end
  end
end
