class PaymentRequestsController < ApplicationController
  def new; end

  def create
    amount = parse_rupees(params[:amount]) or return redirect_to(new_payment_request_path, alert: "Enter an amount")
    req = RequestsService.create!(requester: current_user, amount_minor: amount, mode: current_mode, note: params[:note].to_s[0, 80], payer_handle: params[:from])
    redirect_to payment_request_path(req.token)
  rescue RequestsService::Error => e
    redirect_to new_payment_request_path, alert: e.message
  end

  # Owner sees the QR; anyone else sees a one-tap "Pay" screen.
  def show
    @req = PaymentRequest.includes(:requester).find_by!(token: params[:id])
    @mine = @req.requester_id == current_user.id
    @idempotency_key = SecureRandom.uuid   # one key per rendered form => double-click safe
  end

  # Paying a request (and a split-bill share) is a P2P transfer to the requester, so it gets what a
  # web transfer gets: the passkey / TOTP step-up above the threshold, the W8 behaviour score under
  # the payer's wallet lock (RequestsService.pay!(context:) -> TransfersService), and run_once.
  # The score's step-up comes back here with step_up=1; a block is refused, its RiskAlert commits.
  def pay
    req = PaymentRequest.includes(:requester).find_by!(token: params[:id])
    authorize req, :pay?   # W6: not your own request, still open
    context = money_out_context(req.amount_minor, "transfer", req.requester_id) or
      return redirect_to(payment_request_path(req.token), alert: "Approve this amount with your passkey or a 2FA code.")
    res = run_once do
      t = RequestsService.pay!(request: req, payer: current_user, context:)
      AuditLog.record!("transfer.sent", subject: t.public_id, amount_minor: t.amount_minor, request: req.token)
      [201, { "id" => t.public_id }]
    rescue RequestsService::Error => e
      [422, { "error" => e.message, "code" => "request_closed" }]
    rescue TransfersService::Rejected => e
      [422, { "error" => e.message, "code" => e.code }]
    end
    if res.status == 201
      redirect_to transfer_path(res.body["id"]), notice: res.replayed ? "Already paid (duplicate click ignored)." : "Request paid ✓"
    elsif res.body["code"] == "step_up_required"
      redirect_to payment_request_path(req.token, step_up: 1), alert: money_out_alert(res.body["code"], res.body["error"])
    else
      redirect_to payment_request_path(req.token), alert: res.body["error"] || res.body.dig("error", "message")
    end
  end

  def decline
    req = PaymentRequest.find_by!(token: params[:id])
    authorize req, :decline?   # W6: only the addressed payer
    req.update!(status: "declined")
    redirect_to wallet_path, notice: "Request declined"
  end
end
