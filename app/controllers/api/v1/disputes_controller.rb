module Api
  module V1
    # Merchant side of a chargeback: read, submit evidence (update), or accept (close).
    class DisputesController < BaseController
      before_action :authenticate_merchant!

      def index = paginate(scope.includes(:payment_intent)) { serialize(_1) }
      def show = render(json: serialize(scope.find_by!(public_id: params[:id])))

      # evidence[product_description]=... ; submit=false keeps it as a draft
      def update
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          service_result do
            ev = params[:evidence].respond_to?(:permit) ? params[:evidence].permit(*Dispute::EVIDENCE_FIELDS).to_h : {}
            DisputesService.submit_evidence!(dispute: scope.find_by!(public_id: params[:id]), evidence: ev, submit: params[:submit].to_s != "false").as_api_json
          end
        end
      end

      def close
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          service_result { DisputesService.accept!(dispute: scope.find_by!(public_id: params[:id])).as_api_json }
        end
      end

      private

      def scope = @merchant.disputes.where(mode: @mode)
      def serialize(d) = expand?(:payment_intent) ? d.as_api_json.merge(payment_intent: d.payment_intent.as_api_json) : d.as_api_json
    end
  end
end
