module Api
  module V1
    class RefundsController < BaseController
      before_action :authenticate_merchant!
      def show = render(json: scope.find_by!(public_id: params[:id]).then { serialize(_1) })
      def index = paginate(scope) { serialize(_1) }

      private

      def scope = Refund.joins(:payment_intent).where(payment_intents: { merchant_id: @merchant.id, mode: @mode }).includes(:payment_intent)
      def serialize(r) = expand?(:payment_intent) ? r.as_api_json.merge(payment_intent: r.payment_intent.as_api_json) : r.as_api_json
    end
  end
end
