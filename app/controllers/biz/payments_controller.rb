module Biz
  class PaymentsController < BaseController
    def create   # "Create test payment link" button in the dashboard
      amount = parse_rupees(params[:amount]) or return redirect_to(biz_dashboard_path, alert: "Enter a valid amount.")
      pi, secret = PaymentsService.create!(merchant:, mode: current_mode, amount_minor: amount, description: params[:description].presence || "Payment link")
      redirect_to checkout_path(pi.public_id, secret:)
    rescue PaymentsService::Error => e
      redirect_to biz_dashboard_path, alert: e.message
    end

    def refund
      pi = policy_scope(PaymentIntent).find_by!(public_id: params[:id])
      PaymentsService.refund!(intent: pi, amount_minor: params[:amount].presence&.then { parse_rupees(_1) }, reason: params[:reason].presence || "requested_by_customer", note: params[:note])
      MerchantStats.expire(merchant, pi.mode)   # the merchant sees the refund in the tiles at once (W3)
      AuditLog.record!("payment.refunded", subject: pi.public_id)
      redirect_to biz_dashboard_path, notice: "Refunded #{pi.public_id}."
    rescue PaymentsService::Error => e
      redirect_to biz_dashboard_path, alert: e.message
    end
  
    # W4 manual capture (full or partial) / void of an authorization
    def capture
      pi = policy_scope(PaymentIntent).find_by!(public_id: params[:id])
      PaymentsService.capture!(intent: pi, amount_minor: params[:amount].presence&.then { parse_rupees(_1) })
      MerchantStats.expire(merchant, pi.mode)
      AuditLog.record!("payment.captured", subject: pi.public_id, amount_minor: pi.reload.amount_minor)
      redirect_to biz_dashboard_path, notice: "Captured #{Books.fmt(pi.amount_minor)}."
    rescue PaymentsService::Error => e
      redirect_to biz_dashboard_path, alert: e.message
    end

    def void
      pi = policy_scope(PaymentIntent).find_by!(public_id: params[:id])
      PaymentsService.cancel!(intent: pi, reason: "merchant_void")
      AuditLog.record!("payment.voided", subject: pi.public_id)
      redirect_to biz_dashboard_path, notice: "Authorisation released."
    rescue PaymentsService::Error => e
      redirect_to biz_dashboard_path, alert: e.message
    end
  end
end
