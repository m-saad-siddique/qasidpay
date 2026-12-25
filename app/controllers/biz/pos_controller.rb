module Biz
  # Counter screen: type amount -> big dynamic QR (amount locked) -> turns green when paid.
  class PosController < BaseController
    def show
      if (amount = parse_rupees(params[:amount]))
        @intent, secret = PaymentsService.create!(merchant:, mode: current_mode, amount_minor: amount, description: params[:note].presence || "Counter sale")
        @url = checkout_url(@intent.public_id, secret:)
      end
      @static_url = merchant_qr_url(merchant.public_id)
    end

    def status
      pi = policy_scope(PaymentIntent).find_by!(public_id: params[:id])
      render json: { status: pi.status, paid: pi.status == "succeeded" }
    end
  end
end
