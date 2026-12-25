# Scan -> one screen -> one tap.  /to/:handle[?a=<signed amount>]
class QuickPaysController < ApplicationController
  before_action :load_recipient

  def show
    @fixed = SignedAmount.read(params[:a])
    @key = SecureRandom.uuid
    @wallet = current_user.wallet(current_mode)
  end

  def create
    fixed = SignedAmount.read(params[:a])
    amount = fixed ? fixed["a"] : parse_rupees(params[:amount])
    return redirect_to(quick_pay_path(@recipient.handle, a: params[:a]), alert: "Enter an amount") unless amount
    # W8: the same behaviour score as /transfers (step-up above the threshold or when the score asks).
    context = money_out_context(amount, "transfer", @recipient.id) or
      return redirect_to(quick_pay_path(@recipient.handle, a: params[:a]), alert: "Amounts above Rs #{User::STEP_UP_THRESHOLD / 100} need your passkey or 2FA code")
    res = Idempotency.run(scope: "user:#{current_user.id}", key: params[:idempotency_key], fingerprint: Idempotency.fingerprint(request)) do
      t = TransfersService.send_money!(sender: current_user, recipient_handle: @recipient.handle, amount_minor: amount,
                                       note: (fixed && fixed["n"].presence) || params[:note].to_s[0, 140], mode: current_mode, context:)
      [201, { "id" => t.public_id }]
    rescue TransfersService::Rejected => e
      [422, { "error" => e.message, "code" => e.code }]
    end
    return redirect_to(transfer_path(res.body["id"]), notice: "Paid #{@recipient.first_name} ✓") if res.status == 201
    if res.body["code"] == "step_up_required"
      return redirect_to(quick_pay_path(@recipient.handle, a: params[:a], amount: (params[:amount] unless fixed), step_up: 1), alert: money_out_alert(res.body["code"], res.body["error"]))
    end
    redirect_to quick_pay_path(@recipient.handle, a: params[:a]), alert: res.body["error"]
  end

  private def load_recipient
    @recipient = User.find_by!(handle: params[:handle].to_s.downcase)
    redirect_to receive_path, alert: "That's your own QR 🙂" if @recipient.id == current_user.id
  end
end
