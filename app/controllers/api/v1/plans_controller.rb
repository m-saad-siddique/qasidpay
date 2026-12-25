module Api
  module V1
    class PlansController < BaseController
      before_action :authenticate_merchant!

      def create
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          service_result(created: true) do
            Plan.create!(merchant: @merchant, mode: @mode, name: params.require(:name).to_s[0, 80], amount_minor: Integer(params.require(:amount)),
                         interval: params[:interval].presence || "month", interval_count: Integer(params[:interval_count] || 1),
                         trial_days: Integer(params[:trial_period_days] || 0)).as_api_json
          end
        end
      end

      def show = render(json: scope.find_by!(public_id: params[:id]).as_api_json.merge(subscribe_url: subscribe_page_url(params[:id])))
      def index = paginate(scope) { _1.as_api_json }

      private def scope = @merchant.plans.where(mode: @mode)
    end
  end
end
