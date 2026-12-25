module Api
  module V1
    class InvoicesController < BaseController
      before_action :authenticate_merchant!

      # lines[][description], lines[][amount]; customer: email or @handle; due_date YYYY-MM-DD
      def create
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          service_result(created: true) do
            items = Array(params.require(:lines)).first(20).map { |l| l.respond_to?(:permit) ? l.permit(:description, :amount).to_h : {} }
            InvoicesService.create!(merchant: @merchant, mode: @mode, items:, due_date: params.require(:due_date),
              customer_email: params[:customer_email].to_s[0, 120].presence, customer_name: params[:customer_name].to_s[0, 80].presence,
              customer_handle: params[:customer].to_s[0, 80].presence, memo: params[:memo]).as_api_json
          end
        end
      end

      def show = render(json: scope.find_by!(public_id: params[:id]).as_api_json)
      def index = paginate(params[:status].present? ? scope.where(status: params[:status]) : scope) { _1.as_api_json }

      def void
        idempotent("merchant:#{@merchant.id}:#{@mode}") { service_result { InvoicesService.void!(scope.find_by!(public_id: params[:id])).as_api_json } }
      end

      private def scope = @merchant.invoices.where(mode: @mode).includes(:subscription, :payment_intent)
    end
  end
end
