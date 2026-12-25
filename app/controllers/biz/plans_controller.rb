module Biz
  class PlansController < BaseController
    def index
      @plans = merchant.plans.where(mode: current_mode).order(id: :desc)
    end

    def create
      amount = parse_rupees(params[:amount]) or return redirect_to(biz_plans_path, alert: "Enter a price.")
      merchant.plans.create!(mode: current_mode, name: params[:name].to_s.strip, amount_minor: amount, interval: params[:interval].presence || "month",
                             interval_count: 1, trial_days: params[:trial_days].to_i)
      redirect_to biz_plans_path, notice: "Plan created."
    rescue ActiveRecord::RecordInvalid => e
      redirect_to biz_plans_path, alert: e.message
    end
  end
end
