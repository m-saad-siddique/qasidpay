class TransfersController < ApplicationController
  def new
    @idempotency_key = SecureRandom.uuid   # one key per rendered form => double-click safe
  end

  def create
    amount = parse_rupees(params[:amount])
    return redirect_to(new_transfer_path, alert: "Enter a valid amount.") unless amount

    stepped_up = false
    if amount > User::STEP_UP_THRESHOLD
      unless current_user.strong_auth_enrolled?
        return redirect_to security_path, alert: "Turn on 2FA or add a passkey to send more than Rs #{User::STEP_UP_THRESHOLD / 100}."
      end
      payee = User.find_by_handle_or_contact(params[:recipient])&.id
      unless StepUp.approve!(session: Current.session, user: current_user, purpose: "transfer", amount_minor: amount, target: payee, totp_code: params[:totp_code])
        return redirect_to(new_transfer_path, alert: "Approve this amount with your passkey or a 2FA code.")
      end
      stepped_up = true
    elsif params[:step_up] == "1" && current_user.strong_auth_enrolled?
      # W8: the behaviour score asked for a step-up on a small amount; approve THIS transfer
      payee = User.find_by_handle_or_contact(params[:recipient])&.id
      stepped_up = StepUp.approve!(session: Current.session, user: current_user, purpose: "transfer", amount_minor: amount, target: payee, totp_code: params[:totp_code])
    end
    risk_context = BehaviourRisk.context(channel: "web", session: Current.session, hint: params[:bh], step_up_passed: stepped_up, mode: current_mode)

    res = Idempotency.run(scope: "user:#{current_user.id}", key: params[:idempotency_key], fingerprint: Idempotency.fingerprint(request)) do
      t = TransfersService.send_money!(sender: current_user, recipient_handle: params[:recipient], amount_minor: amount,
                                       note: params[:note].to_s[0, 140], mode: current_mode, context: risk_context)
      AuditLog.record!("transfer.sent", subject: t.public_id, amount_minor: amount)
      [201, { "id" => t.public_id }]
    rescue TransfersService::Rejected => e
      [422, { "error" => e.message, "code" => e.code }]
    end
    if res.status == 201
      redirect_to transfer_path(res.body["id"]), notice: res.replayed ? "Already sent (duplicate click ignored)." : "Money sent."
    elsif res.body["code"] == "step_up_required"
      msg = current_user.strong_auth_enrolled? ? res.body["error"] : "This payment needs a second factor. Turn on 2FA or add a passkey under Security, then send it again."
      redirect_to new_transfer_path(to: params[:recipient], amount: params[:amount], step_up: 1), alert: msg
    else
      redirect_to new_transfer_path, alert: res.body["error"] || res.body.dig("error", "message")
    end
  end

  def show
    @transfer = policy_scope(Transfer).find_by!(public_id: params[:id])   # W6: TransferPolicy::Scope (sender or recipient)
    @receipt = Ledger.receipt_for(@transfer.journal_entry) if @transfer.journal_entry
  end
end
