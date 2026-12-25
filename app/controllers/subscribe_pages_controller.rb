# Hosted subscribe page: /s/<plan>. The customer reads the mandate text and agrees;
# the mandate (with IP + time) is the consent record for every later charge.
class SubscribePagesController < ApplicationController
  layout "auth"
  skip_before_action :require_authentication, only: :show
  before_action { @plan = Plan.includes(:merchant).find_by!(public_id: params[:plan_id], active: true) }

  def show
    @authed = authenticated?
    session[:return_to_after_authenticating] = request.url unless @authed
  end

  def create
    return redirect_to(subscribe_page_path(@plan.public_id), alert: "Tick the box to authorise the charges.") unless params[:consent] == "1"
    mandate = SubscriptionsService.consent!(user: current_user, merchant: @plan.merchant, mode: @plan.mode, max_amount_minor: @plan.amount_minor, ip: request.remote_ip)
    sub = SubscriptionsService.subscribe!(plan: @plan, user: current_user, mandate:)
    AuditLog.record!("subscription.created", subject: sub.public_id, mandate: mandate.public_id)
    redirect_to my_subscriptions_path, notice: "Subscribed to #{@plan.name}."
  rescue SubscriptionsService::Error => e
    redirect_to subscribe_page_path(@plan.public_id), alert: e.message
  end
end
