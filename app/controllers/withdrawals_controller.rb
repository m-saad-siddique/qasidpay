class WithdrawalsController < ApplicationController
  def new = @idempotency_key = SecureRandom.uuid

  def create
    amount = parse_rupees(params[:amount]) or return redirect_to(new_withdrawal_path, alert: "Enter a valid amount.")
    iban = params[:iban].to_s.gsub(/\s/, "").upcase
    # Money leaving the platform: always step-up when the user has a second factor.
    stepped_up = current_user.strong_auth_enrolled?
    if stepped_up &&
       !StepUp.approve!(session: Current.session, user: current_user, purpose: "withdrawal", amount_minor: amount, target: iban, totp_code: params[:totp_code])
      return redirect_to new_withdrawal_path, alert: "Approve the withdrawal with your passkey or a 2FA code."
    end
    # W8: the behaviour score (BehaviourRisk.score_bank) runs in BankingService under the wallet lock.
    # A user with a second factor always stepped up above, so for them only a review alert can follow;
    # without one, a step-up answer asks them to set one up and a block refuses.
    context = BehaviourRisk.context(channel: "web", session: Current.session, hint: params[:bh], step_up_passed: stepped_up, mode: current_mode)
    res = run_once do
      bt = BankingService.request_withdrawal!(user: current_user, amount_minor: amount, iban: params[:iban], mode: current_mode, context:)
      AuditLog.record!("withdrawal.requested", amount_minor: amount)
      [201, { "id" => bt.public_id, "held" => bt.status == "awaiting_approval" }]
    rescue BankingService::RiskRefused => e
      [422, { "error" => money_out_alert(e.code, e.message), "code" => e.code }]
    rescue BankingService::Error => e
      [422, { "error" => e.message }]
    end
    return redirect_to(wallet_path, notice: res.body["held"] ? DualControl::HELD_NOTICE : "Withdrawal on its way to your bank.") if res.status == 201
    redirect_to new_withdrawal_path, alert: res.body["error"]
  end
end
