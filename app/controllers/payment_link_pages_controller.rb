# Public payment link: /l/<id>. Each visit that pays creates its own PaymentIntent;
# the use is counted only when that payment succeeds (PaymentsService.use_link!).
class PaymentLinkPagesController < ApplicationController
  layout "auth"
  skip_before_action :require_authentication
  before_action :load_link
  # unauthenticated + creates a PaymentIntent: per IP
  rate_limit to: 20, within: 1.minute, only: :create, with: -> { redirect_to payment_link_page_path(params[:id]), alert: "Too many attempts - wait a minute." }

  include PowGate   # W8 bots: each attempt creates a PaymentIntent - priced with a proof-of-work

  def show = prepare_pow("plink:#{@link.public_id}", BotGuard.anon_pow_bits("plink", request.remote_ip))

  def create
    return redirect_to(payment_link_page_path(@link.public_id), alert: "This link is no longer available.") unless @link.usable?
    bits = BotGuard.anon_pow_bits("plink", request.remote_ip)
    BotGuard.anon_hit!("plink", request.remote_ip)
    return redirect_to(payment_link_page_path(@link.public_id), alert: "One moment - this browser is being checked. Press the button again.") unless pow_passed?("plink:#{@link.public_id}", bits)
    amount = @link.amount_minor || parse_rupees(params[:amount])
    return redirect_to(payment_link_page_path(@link.public_id), alert: "Enter an amount.") unless amount&.between?(@link.min_amount_minor, @link.max_amount_minor)
    pi, secret = PaymentsService.create!(merchant: @link.merchant, mode: @link.mode, amount_minor: amount, description: @link.description,
                                         capture_method: @link.capture_method, payment_link: @link)
    redirect_to checkout_path(pi.public_id, secret:)
  rescue PaymentsService::Error => e
    redirect_to payment_link_page_path(@link.public_id), alert: e.message
  end

  private def load_link = (@link = PaymentLink.includes(:merchant).find_by!(public_id: params[:id]))
end
