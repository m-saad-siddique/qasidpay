module Biz
  class SubscriptionsController < BaseController
    def index
      @subscriptions = merchant.subscriptions.where(mode: current_mode).includes(:plan, :user, :test_clock).order(id: :desc).limit(100)
      @invoices = Invoice.where(merchant:, mode: current_mode).where.not(subscription_id: nil).order(id: :desc).limit(20)
    end

    def cancel
      sub = policy_scope(Subscription).find_by!(public_id: params[:id])
      SubscriptionsService.cancel!(sub, at_period_end: params[:at_period_end] == "1")
      redirect_to biz_subscriptions_path, notice: "Subscription cancelled."
    rescue SubscriptionsService::Error => e
      redirect_to biz_subscriptions_path, alert: e.message
    end
  end
end
