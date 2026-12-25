# Customer raises a dispute on a wallet payment (like calling the card issuer).
class PaymentDisputesController < ApplicationController
  def create
    pi = PaymentIntent.where(customer: current_user, mode: current_mode).find_by!(public_id: params[:payment_intent])
    d = DisputesService.open!(intent: pi, reason: params[:reason], note: params[:note])
    AuditLog.record!("dispute.opened", subject: d.public_id, payment: pi.public_id)
    redirect_to wallet_path, notice: "Dispute opened. #{pi.merchant.name} has until #{d.evidence_due_by.to_date} to respond."
  rescue DisputesService::Error => e
    redirect_to wallet_path, alert: e.message
  end
end
