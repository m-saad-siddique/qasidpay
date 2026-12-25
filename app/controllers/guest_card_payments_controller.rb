# W8 bots: card-not-present payment by card number on the hosted checkout (POST /pay/:id/card) -
# the endpoint card testers love: an anonymous form that answers "approved / declined".
#
# Defences, in order (cheapest first):
#   1. source refused after CARD_IP_LIMIT declines in 15 min (BotGuard counters, Redis, all workers)
#   2. an intent dies after 3 declines (cancelled: no more guesses against it)
#   3. proof-of-work on every attempt; much harder while the merchant is under a card-testing burst
#   4. honeytoken card numbers -> alarm + block
#   5. one generic "declined" for unknown number / wrong expiry / wrong CVV (no field oracle); a real
#      card's wrong CVV/expiry is recorded as a decline ON THAT CARD -> RiskEngine freezes it after 5
#   6. a merchant burst (>= CARD_MERCHANT_ATTACK declines in 10 min) opens a card_testing_attack alert and
#      PAUSES card-number payments at that merchant while it lasts (signed-in wallet payments still work) -
#      the distributed bot that rotates IPs and solves every PoW is stopped here
# Then the normal path: PaymentsService.confirm! (card controls + 3-D Secure enforced there).
class GuestCardPaymentsController < ApplicationController
  include PowGate
  allow_unauthenticated_access
  before_action :load_intent
  rate_limit to: 30, within: 1.minute, only: :create, with: -> { redirect_to checkout_path(params[:id], secret: params[:secret]), alert: "Too many attempts - wait a minute." }

  def create
    ip = request.remote_ip
    return back("Too many declined cards from this network. Try again later.") if BotGuard.card_ip_blocked?(ip)
    if BotGuard.enforce? && BotGuard.card_attack_on?(@intent.merchant_id)
      return back("Card-number payments are paused at this shop for a few minutes (unusual activity). Sign in to pay with your QasidPay wallet.")
    end
    if BotGuard.enforce? && BotGuard.card_intent_burned?(@intent.id)
      cancel_burned_intent!
      return back("This payment was cancelled after too many declined cards. Ask the shop for a new link.")
    end
    return back("One moment - this browser is being checked. Press Pay again.") unless pow_passed?("card:#{@intent.public_id}", BotGuard.card_pow_bits(merchant_id: @intent.merchant_id))

    pan = params[:number].to_s.gsub(/\D/, "")[0, 19]
    if Honeytoken.check("card", pan, ip:, detail: "guest card at merchant #{@intent.merchant_id}")
      return declined!(nil)
    end
    card = pan.length.between?(13, 19) ? Card.find_by(pan_fingerprint: Card.fingerprint(pan), mode: @intent.mode) : nil
    return declined!(card, "incorrect_details") unless card && details_match?(card)

    if ThreeDsService.challenge_required?(card:, amount_minor: @intent.amount_minor)
      ThreeDsService.start!(card:, intent: @intent)
      return back("Approve this payment in the cardholder's QasidPay app.", notice: true)
    end
    PaymentsService.confirm!(intent: @intent, customer: card.user, card:)
    AuditLog.record!("payment.confirmed", subject: @intent.public_id, method: "guest_card", user: card.user)
    back("Paid. Thank you!", notice: true)
  rescue PaymentsService::Error, ThreeDsService::Error => e
    BotGuard.card_declined!(ip: request.remote_ip, merchant_id: @intent.merchant_id, intent_id: @intent.id) if e.is_a?(PaymentsService::Error)
    back("Your card was declined.")   # same answer as a wrong number: no oracle
  end

  private

  def details_match?(card)
    exp_ok = params[:exp_month].to_i == card.exp_month && (params[:exp_year].to_i % 100) == (card.exp_year % 100)
    cvv = params[:cvc].to_s
    cvv_ok = [Time.current, 1.hour.ago].any? { ActiveSupport::SecurityUtils.secure_compare(card.dynamic_cvv(_1), cvv) }
    exp_ok && cvv_ok
  end

  def declined!(card, reason = nil)
    BotGuard.card_declined!(ip: request.remote_ip, merchant_id: @intent.merchant_id, intent_id: @intent.id)
    if card
      card.authorizations.create!(merchant_name: @intent.merchant.name, mcc: @intent.merchant.mcc, amount_minor: @intent.amount_minor,
                                  status: "declined", decline_reason: reason, channel: "online")
      RiskEngine.assess_card_decline(card, merchant_name: @intent.merchant.name)
    end
    if BotGuard.card_attack_on?(@intent.merchant_id)
      OpsAlerts.raise!("card_testing_attack", key: "m:#{@intent.merchant_id}:#{Time.current.to_i / 600}",
                       message: "card-testing burst at #{@intent.merchant.name}: #{BotGuard.count('cd_m', @intent.merchant_id, 10)} declines in 10 min")
    end
    back("Your card was declined.")
  end

  def cancel_burned_intent!
    PaymentsService.cancel!(intent: @intent, reason: "fraudulent") if %w[requires_payment requires_action].include?(@intent.status)
  rescue PaymentsService::Error
    nil
  end

  def back(msg, notice: false)
    redirect_to checkout_path(@intent.public_id, secret: params[:secret]), notice ? { notice: msg } : { alert: msg }
  end

  def load_intent
    @intent = PaymentIntent.includes(:merchant).find_by!(public_id: params[:id])
    head :not_found unless @intent.secret_matches?(params[:secret].to_s.split("_secret_").last)
  end
end
