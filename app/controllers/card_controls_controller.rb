# W4 card controls: more cards (virtual / single-use / merchant-locked), limits,
# blocked categories, ATM + contactless switches, ATM withdrawal (sandbox), close.
class CardControlsController < ApplicationController
  def create
    Card.transaction do
      current_user.lock!   # MAX_ACTIVE is checked under the user lock (two clicks can't both pass)
      raise ArgumentError, "at most #{Card::MAX_ACTIVE} open cards" if current_user.cards.where(mode: current_mode).where.not(status: "closed").count >= Card::MAX_ACTIVE
      kind = params[:kind].presence_in(Card::KINDS) || "standard"
      Card.issue!(current_user, current_mode, kind:, label: params[:label].to_s.strip[0, 30].presence || kind.humanize,
                  locked_merchant: (params[:locked_merchant].to_s.strip[0, 60].presence if kind == "merchant_locked"))
    end
    AuditLog.record!("card.issued", subject: params[:kind])
    redirect_to card_path, notice: "New card ready."
  rescue ArgumentError, ActiveRecord::RecordInvalid => e
    redirect_to card_path, alert: e.message
  end

  def update
    card = find_card
    limit = params[:daily_limit].presence&.then { parse_rupees(_1) }
    card.update!({ daily_limit_minor: limit, atm_enabled: bool(:atm_enabled), contactless_enabled: bool(:contactless_enabled),
                   blocked_mccs: params.key?(:blocked) ? Array(params[:blocked]).flat_map { SpendingAnalytics::CATEGORIES.dig(_1, :mccs) || [] }.uniq : nil }.compact)
    AuditLog.record!("card.controls_changed", subject: card.last4, daily_limit: card.daily_limit_minor, atm: card.atm_enabled, contactless: card.contactless_enabled)
    redirect_to card_path(card: card.id), notice: "Card controls saved."
  end

  # W8: NOT behaviour-scored, on purpose: SANDBOX ONLY, this button plays the ATM. A cash withdrawal
  # is a card-present network authorisation (PIN, atm_enabled switch, card daily limit, CardsService
  # rules), not a web-session payment, so there is no session/payee for BehaviourRisk to score.
  def atm
    return head(:forbidden) unless current_mode == "test"
    card = find_card
    amount = parse_rupees(params[:amount]) or return redirect_to(card_path(card: card.id), alert: "Enter an amount.")
    CardsService.atm_withdraw!(card:, amount_minor: amount)
    redirect_to card_path(card: card.id), notice: "Cash dispensed: #{Books.fmt(amount)} (+ #{Books.fmt(CardsService::ATM_FEE_MINOR)} fee)."
  rescue CardsService::Declined, ArgumentError => e
    redirect_to card_path(card: card&.id), alert: "Declined: #{e.message.humanize}"
  end

  def close
    card = find_card
    return redirect_to(card_path, alert: "This card has a pending hold - wait until it settles.") if card.authorizations.where(status: "held").exists?
    card.update!(status: "closed")
    AuditLog.record!("card.closed", subject: card.last4)
    redirect_to card_path, notice: "Card ••#{card.last4} closed."
  end

  private

  def find_card = current_user.cards.where(mode: current_mode).where.not(status: "closed").find(params[:id])
  def bool(k) = params.key?(k) ? params[k] == "1" : nil
end
