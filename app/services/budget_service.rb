# Monthly budgets per category: one notification at 80 % and one at 100 % per month.
# The alert level is advanced with a conditional UPDATE, so two parallel payments
# can't both send the same alert.
module BudgetService
  module_function

  def check!(user:, mode:, category:)
    b = user.budgets.find_by(mode:, category:) or return
    month = Date.current.strftime("%Y-%m")
    spent = SpendingAnalytics.monthly(user, mode)[category].to_i
    pct = spent * 100 / b.limit_minor
    level = pct >= 100 ? 100 : (pct >= 80 ? 80 : 0)
    return if level.zero?
    current = b.alerted_month == month ? b.alerted_level : 0
    return if level <= current
    won = Budget.where(id: b.id).where("alerted_month IS DISTINCT FROM ? OR alerted_level < ?", month, level)
                .update_all(alerted_level: level, alerted_month: month, updated_at: Time.current) == 1
    return unless won
    label = SpendingAnalytics::CATEGORIES.dig(category, :label)
    Notification.notify!(user, "budget", level == 100 ? "Over budget: #{label}" : "80% of your #{label} budget used",
                         "#{Books.fmt(spent)} of #{Books.fmt(b.limit_minor)} this month", url: Rails.application.routes.url_helpers.insights_path)
  end
end
