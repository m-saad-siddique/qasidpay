# The customer's side of recurring billing: subscriptions + the mandates behind them.
class MySubscriptionsController < ApplicationController
  def index
    @subscriptions = Subscription.where(user: current_user, mode: current_mode).includes(:plan, :merchant).order(id: :desc)
    @mandates = current_user.mandates.where(mode: current_mode).includes(:merchant).order(id: :desc)
  end

  def cancel
    sub = Subscription.where(user: current_user).find_by!(public_id: params[:id])
    SubscriptionsService.cancel!(sub, at_period_end: params[:at_period_end] == "1")
    AuditLog.record!("subscription.canceled_by_customer", subject: sub.public_id)
    redirect_to my_subscriptions_path, notice: "Subscription cancelled."
  rescue SubscriptionsService::Error => e
    redirect_to my_subscriptions_path, alert: e.message
  end

  # Revoking the mandate stops all future charges from that merchant (and cancels its subscriptions).
  def revoke
    m = current_user.mandates.find_by!(public_id: params[:mandate_id])
    Mandate.transaction do
      m.lock!
      m.revoke! if m.active?
      m.subscriptions.where(status: %w[trialing active past_due paused]).find_each { SubscriptionsService.cancel!(_1) }
    end
    AuditLog.record!("mandate.revoked", subject: m.public_id)
    redirect_to my_subscriptions_path, notice: "#{m.merchant.name} can no longer charge your wallet."
  end
end
