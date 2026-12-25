# Saved bank payees (IBAN or Raast ID), verified by a title fetch, and Raast sends.
class BeneficiariesController < ApplicationController
  # title fetch reveals an account holder's name: slow down IBAN/Raast-ID enumeration
  rate_limit to: 10, within: 10.minutes, only: :create, by: -> { current_user.id }, with: -> { redirect_to beneficiaries_path, alert: "Too many new payees - try again later." }
  rate_limit to: 20, within: 1.minute, only: :pay, by: -> { current_user.id }, with: -> { redirect_to beneficiaries_path, alert: "Too many attempts." }
  include PowGate
  before_action -> { refuse_risky_session!("add a payee") }, only: :create   # W8 bots: ATO after credential stuffing
  def index
    @beneficiaries = current_user.beneficiaries.order(:nickname)
    @sends = BankTransfer.where(user: current_user, mode: current_mode, kind: "raast").order(id: :desc).limit(10)
    @idempotency_key = SecureRandom.uuid
  end

  def create
    b = RaastService.add_beneficiary!(user: current_user, nickname: params[:nickname], kind: params[:kind].presence_in(%w[iban alias]) || "iban",
                                      iban: params[:iban].to_s.delete(" ").upcase.presence, raast_alias: params[:raast_alias].to_s.strip.presence)
    AuditLog.record!("beneficiary.added", subject: b.public_id, title: b.account_title)
    redirect_to beneficiaries_path, notice: "Saved: #{b.account_title} · #{b.bank_name}"
  rescue RaastService::Error => e
    redirect_to beneficiaries_path, alert: e.message
  end

  def destroy
    b = current_user.beneficiaries.find_by!(public_id: params[:id])
    return redirect_to(beneficiaries_path, alert: "This payee has an active standing order - cancel it first.") if b.then { ScheduledTransfer.where(beneficiary: _1, status: "active").exists? }
    b.destroy!
    redirect_to beneficiaries_path, notice: "Payee removed."
  end

  def pay
    b = current_user.beneficiaries.find_by!(public_id: params[:id])
    amount = parse_rupees(params[:amount]) or return redirect_to(beneficiaries_path, alert: "Enter a valid amount.")
    # W8: step-up above the threshold or when the behaviour score asks; the score runs in RaastService.send!
    context = money_out_context(amount, "raast", b.id) or
      return redirect_to(beneficiaries_path(step_up: b.public_id, amount: params[:amount]), alert: "Approve this amount with your passkey or a 2FA code.")
    res = run_once do
      bt = RaastService.send!(user: current_user, beneficiary: b, amount_minor: amount, mode: current_mode, context:)
      AuditLog.record!("raast.sent", subject: bt.public_id, amount_minor: amount, beneficiary: b.public_id)
      [200, { "id" => bt.public_id, "held" => bt.status == "awaiting_approval" }]
    rescue RaastService::Refused => e
      [422, { "error" => e.message, "code" => e.code }]
    rescue RaastService::Error => e
      [422, { "error" => e.message }]
    end
    if res.status == 200
      redirect_to beneficiaries_path, notice: res.body["held"] ? DualControl::HELD_NOTICE : "Sent #{Books.fmt(amount)} to #{b.account_title} via Raast."
    elsif res.body["code"] == "step_up_required"
      redirect_to beneficiaries_path(step_up: b.public_id, amount: params[:amount]), alert: money_out_alert(res.body["code"], res.body["error"])
    else
      redirect_to beneficiaries_path, alert: res.body["error"]
    end
  end
end
