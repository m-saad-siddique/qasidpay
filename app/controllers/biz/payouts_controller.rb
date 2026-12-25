module Biz
  # Balance, payout schedule, rolling reserve, and on-demand (standard / instant) payouts.
  class PayoutsController < BaseController
    def show
      @available = PayoutsService.available_minor(merchant, current_mode)
      @reserve = merchant.reserve_account(current_mode).balance_minor
      @payouts = BankTransfer.where(merchant:, mode: current_mode, direction: "outbound").order(id: :desc).limit(20)
      @idempotency_key = SecureRandom.uuid
    end

    # W8: NOT behaviour-scored, on purpose: a payout goes to the merchant's OWN verified settlement
    # account (KYB), never to a payee chosen per payment; MerchantBreaker + DualControl + step-up guard it.
    def create
      amount = parse_rupees(params[:amount]) or return redirect_to(biz_payouts_path, alert: "Enter a valid amount.")
      return redirect_to(biz_payouts_path, alert: "Approve this payout with your passkey or a 2FA code.") unless step_up_ok?(amount, "payout", merchant.id)
      res = run_once do
        bt = PayoutsService.create!(merchant:, mode: current_mode, amount_minor: amount, method: params[:method].presence_in(%w[standard instant]) || "standard")
        AuditLog.record!("payout.created", subject: bt.public_id, amount_minor: amount, fee: bt.fee_minor)
        [200, { "held" => bt.status == "awaiting_approval" }]
      rescue PayoutsService::Error => e
        [422, { "error" => e.message }]
      end
      res.status == 200 ? redirect_to(biz_payouts_path, notice: res.body["held"] ? DualControl::HELD_NOTICE : "Payout started.") : redirect_to(biz_payouts_path, alert: res.body["error"])
    end

    def update
      merchant.update!(payout_schedule: params[:payout_schedule].presence_in(%w[daily weekly manual]) || merchant.payout_schedule,
                       payout_weekday: params[:payout_weekday].presence&.to_i&.clamp(0, 6) || merchant.payout_weekday)
      AuditLog.record!("payout.schedule_changed", subject: merchant.public_id, schedule: merchant.payout_schedule)
      redirect_to biz_payouts_path, notice: "Payout schedule saved."
    end
  end
end
