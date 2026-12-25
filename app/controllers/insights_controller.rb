class InsightsController < ApplicationController
  def show
    @month = params[:month].present? ? (Date.strptime(params[:month], "%Y-%m") rescue Date.current) : Date.current
    @spend = SpendingAnalytics.monthly(current_user, current_mode, @month)
    @trend = SpendingAnalytics.trend(current_user, current_mode)
    @budgets = current_user.budgets.where(mode: current_mode).index_by(&:category)
  end
end
