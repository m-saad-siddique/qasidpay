# Hosted checkout: the merchant sends the customer here with the client secret.
class CheckoutsController < ApplicationController
  layout "auth"
  skip_before_action :require_authentication, only: :show
  before_action :load_intent
  # 3-D Secure: each challenge allows 3 codes; this caps how many challenges (and codes) one user can burn through
  rate_limit to: 10, within: 5.minutes, only: %i[create challenge], by: -> { current_user&.id || request.remote_ip }, with: -> { redirect_to checkout_path(params[:id], secret: params[:secret]), alert: "Too many attempts - wait a few minutes." }

  def show
    @authed = authenticated?
    session[:return_to_after_authenticating] = request.url unless @authed
    @wallet = current_user&.wallet(@intent.mode) if @authed
    @cards = current_user.cards.where(mode: @intent.mode, status: "active").order(:id) if @authed
    @challenge = CardChallenge.where(payment_intent: @intent, user: current_user, status: "pending").last if @authed
    @test_code = session.delete(:test_3ds_code) if @challenge && @intent.mode == "test"
  end

  # W8: NOT behaviour-scored, on purpose: the merchant (KYB'd) created the intent and fixed its
  # amount through the API; the payer only approves it (cards: 3-D Secure). The payer-typed shop
  # payment (static QR, MerchantQrsController) IS scored. Merchant money-out is guarded by
  # MerchantBreaker + DualControl, and disputes/refunds can return the money.
  # Pay from the wallet, or with a QasidPay card (W4: card controls + 3-D Secure).
  def create
    card = params[:card_id].presence && current_user.cards.where(mode: @intent.mode).find(params[:card_id])
    if card && ThreeDsService.challenge_required?(card:, amount_minor: @intent.amount_minor)
      _, code = ThreeDsService.start!(card:, intent: @intent)
      session[:test_3ds_code] = code if code
      return redirect_to(checkout_path(@intent.public_id, secret: params[:secret]), notice: "Approve the payment: enter the code we sent to your QasidPay app.")
    end
    PaymentsService.confirm!(intent: @intent, customer: current_user, card:)
    AuditLog.record!("payment.confirmed", subject: @intent.public_id, method: card ? "card" : "wallet")
    redirect_to checkout_path(@intent.public_id, secret: params[:secret]), notice: @intent.reload.status == "requires_capture" ? "Authorised - you'll be charged when the order ships." : "Paid. Thank you!"
  rescue PaymentsService::Error, ThreeDsService::Error => e
    redirect_to checkout_path(@intent.public_id, secret: params[:secret]), alert: "Payment failed: #{e.message}"
  end

  def challenge
    ch = CardChallenge.where(payment_intent: @intent, user: current_user).find_by!(public_id: params[:challenge_id])
    ThreeDsService.complete!(challenge: ch, code: params[:code], totp: params[:totp])
    AuditLog.record!("payment.confirmed", subject: @intent.public_id, method: "card", three_ds: "passed")
    redirect_to checkout_path(@intent.public_id, secret: params[:secret]), notice: "Paid. Thank you!"
  rescue PaymentsService::Error, ThreeDsService::Error => e
    redirect_to checkout_path(@intent.public_id, secret: params[:secret]), alert: e.message
  end

  private def load_intent
    @intent = PaymentIntent.includes(:merchant).find_by!(public_id: params[:id])
    secret = params[:secret].to_s.split("_secret_").last
    head :not_found unless @intent.secret_matches?(secret)
  end
end
