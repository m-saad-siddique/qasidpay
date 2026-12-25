class BudgetsController < ApplicationController
  def create
    limit = parse_rupees(params[:limit]) or return redirect_to(insights_path, alert: "Enter a monthly limit.")
    b = current_user.budgets.find_or_initialize_by(mode: current_mode, category: params[:category].to_s)
    b.update!(limit_minor: limit, alerted_level: 0, alerted_month: nil)
    BudgetService.check!(user: current_user, mode: current_mode, category: b.category)
    redirect_to insights_path, notice: "Budget saved."
  rescue ActiveRecord::RecordInvalid => e
    redirect_to insights_path, alert: e.message
  end

  def destroy
    current_user.budgets.find(params[:id]).destroy!
    redirect_to insights_path, notice: "Budget removed."
  end
end
