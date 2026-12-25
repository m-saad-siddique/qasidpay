class CardsController < ApplicationController
  before_action :load_card

  def show
    @reveal = params[:reveal] == "1" && (!current_user.totp_enabled || Current.session.second_factor_passed)
    AuditLog.record!("card.details_viewed", subject: @card.last4) if @reveal
    @auths = @card.authorizations.order(id: :desc).limit(10)
  end

  def toggle
    case params[:what]
    when "freeze" then @card.update!(status: @card.frozen_card? ? "active" : "frozen")
    when "online" then @card.update!(online_enabled: !@card.online_enabled)
    end
    AuditLog.record!("card.#{params[:what]}_toggled", subject: @card.last4, status: @card.status, online: @card.online_enabled)
    redirect_to card_path(card: @card.id)
  end

  # W8: card authorisations are NOT behaviour-scored: the card network asks (no web session), and
  # card controls, 3-D Secure and RiskEngine.assess_card_decline (card testing) decide.
  # SANDBOX ONLY: play the role of a shop's card terminal.
  def simulate
    return head(:forbidden) unless current_mode == "test"
    amount = parse_rupees(params[:amount]) or return redirect_to(card_path, alert: "Enter an amount")
    auth = CardsService.authorize!(card: @card, amount_minor: amount, merchant_name: params[:merchant].presence || "Daraz Test Shop")
    redirect_to card_path(card: @card.id), notice: "Approved · Rs #{amount / 100} held at #{auth.merchant_name}"
  rescue CardsService::Declined => e
    redirect_to card_path(card: @card.id), alert: "Declined: #{e.message.humanize}"
  end

  def settle_auth
    auth = @card.authorizations.find_by!(public_id: params[:auth_id])
    params[:op] == "capture" ? CardsService.capture!(auth:) : CardsService.void!(auth:)
    redirect_to card_path(card: @card.id), notice: params[:op] == "capture" ? "Captured" : "Hold released"
  rescue ArgumentError => e   # W8: capture after a void (or vice versa) is a refusal, not a 500
    redirect_to card_path(card: @card.id), alert: e.message
  end

  # W4: several cards; ?card=<id> picks one (scoped to the signed-in user).
  private def load_card
    @cards = current_user.cards.where(mode: current_mode).where.not(status: "closed").order(:id).to_a
    @cards = [Card.issue!(current_user, current_mode)] if @cards.empty?
    @card = @cards.find { _1.id.to_s == params[:card].to_s } || @cards.first
  end
end
