# Static shop QR: payer scans, types the amount, one tap.  /m/:id
# W8: the payer types the amount, so this is scored like the app's QR shop payment: passkey / TOTP
# above the step-up threshold (or when the score asks), then RiskEngine.assess_merchant_payment under
# the payer's money-out lock (BehaviourRisk.serialize!); a refusal is returned out of the savepoint so
# its RiskAlert commits.
class MerchantQrsController < ApplicationController
  before_action { @merchant = Merchant.find_by!(public_id: params[:id]) }

  def show = @key = SecureRandom.uuid

  def create
    amount = parse_rupees(params[:amount]) or return redirect_to(merchant_qr_path(@merchant.public_id), alert: "Enter an amount")
    context = money_out_context(amount, "merchant", @merchant.id) or
      return redirect_to(merchant_qr_path(@merchant.public_id, amount: params[:amount], step_up: 1), alert: "Approve this amount with your passkey or a 2FA code.")
    res = Idempotency.run(scope: "user:#{current_user.id}", key: params[:idempotency_key], fingerprint: Idempotency.fingerprint(request)) do
      out = ActiveRecord::Base.transaction(requires_new: true) do
        BehaviourRisk.serialize!(current_user)
        risk = RiskEngine.assess_merchant_payment(sender: current_user, merchant: @merchant, amount_minor: amount, context:)
        next risk if %i[block step_up].include?(risk.action)   # returned, not raised: its RiskAlert commits
        pi, _ = PaymentsService.create!(merchant: @merchant, mode: current_mode, amount_minor: amount, description: "QR payment")
        PaymentsService.confirm!(intent: pi, customer: current_user)
        pi
      end
      next [201, { "id" => out.public_id }] unless out.is_a?(RiskEngine::Decision)
      out.action == :step_up ? [422, { "error" => out.message, "code" => "step_up_required" }] : [422, { "error" => "Blocked by risk check: #{out.message}", "code" => "risk_#{out.rule}" }]
    rescue PaymentsService::Error => e
      [402, { "error" => e.message }]
    end
    if res.status == 201
      redirect_to merchant_qr_path(@merchant.public_id, paid: res.body["id"]), notice: "Paid #{@merchant.name} ✓"
    elsif res.body["code"] == "step_up_required"
      redirect_to merchant_qr_path(@merchant.public_id, amount: params[:amount], step_up: 1), alert: money_out_alert(res.body["code"], res.body["error"])
    elsif res.body["code"].to_s.start_with?("risk_")
      redirect_to merchant_qr_path(@merchant.public_id), alert: res.body["error"]
    else
      redirect_to merchant_qr_path(@merchant.public_id), alert: "Payment failed: #{res.body['error']}"
    end
  end
end
