module Biz
  class DashboardsController < BaseController
    def show
      scope = merchant.payment_intents.where(mode: current_mode)
      @payments = scope.order(id: :desc).limit(12).includes(chain_settlements: :chain_tx)   # chain receipt per row: no N+1
      stats = MerchantStats.fetch(merchant, current_mode)   # cached aggregates (W3)
      @gross_today, @count_today, @success_rate, @series = stats.values_at(:gross_today, :count_today, :success_rate, :series)
      @pending = merchant.pending_account(current_mode).current_balance_minor
      @batches = merchant.settlement_batches.where(mode: current_mode).order(business_date: :desc).limit(5)
    end
  end
end
