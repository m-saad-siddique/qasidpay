module Api
  module V1
    class PaymentLinksController < BaseController
      before_action :authenticate_merchant!

      def create
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          service_result(created: true) do
            PaymentLink.create!(merchant: @merchant, mode: @mode, description: params.require(:description).to_s[0, 200],
              amount_minor: params[:amount].presence&.then { Integer(_1) }, max_uses: params[:max_uses].presence&.then { Integer(_1).clamp(1, 1_000_000) },
              capture_method: params[:capture_method].presence || "automatic",
              expires_at: params[:expires_at].presence&.then { Time.zone.at(Integer(_1)) }).as_api_json
          end
        end
      end

      def show = render(json: scope.find_by!(public_id: params[:id]).as_api_json)
      def index = paginate(scope) { _1.as_api_json }

      # Only "active": false is accepted (deactivate); a used-up link can't be revived.
      def update
        link = scope.find_by!(public_id: params[:id])
        return render_error(400, "invalid_request", "only active=false is supported") unless params[:active].to_s == "false"
        link.update!(status: "inactive") if link.status == "active"
        render json: link.as_api_json
      end

      private def scope = @merchant.payment_links.where(mode: @mode)
    end
  end
end
