# Utility bills + mobile top-ups: pick biller -> look the bill up -> pay.
class BillsController < ApplicationController
  rate_limit to: 20, within: 5.minutes, only: :inquiry, by: -> { current_user.id }, with: -> { redirect_to bills_path, alert: "Too many look-ups - wait a few minutes." }
  def index
    @billers = BillsService.billers.group_by { _1["category"] }
    @bill = session.delete(:bill_inquiry)
    @payments = current_user.bill_payments.where(mode: current_mode).includes(:bank_transfer).order(id: :desc).limit(10)
    @idempotency_key = SecureRandom.uuid
  end

  def inquiry
    res = BillsService.inquiry!(biller_code: params[:biller], consumer_number: params[:consumer].to_s.strip)
    session[:bill_inquiry] = res.slice("biller", "customer_name", "amount", "due_date", "billing_month", "open_amount").merge("consumer" => params[:consumer].to_s.strip.upcase)
    redirect_to bills_path
  rescue BillsService::Error => e
    redirect_to bills_path, alert: e.message
  end

  # W8: NOT behaviour-scored, on purpose: the payee is a biller from a fixed catalogue (regulated
  # utilities / telcos, BillsService.billers) against a consumer number, never an account that can
  # pass money on, so the score's mule signals (new payee, fan-in, fresh payee) mean nothing here.
  # Step-up above the threshold, per-txn/daily limits and run_once apply. docs/upgrade/W8-redteam.md.
  def create
    amount = parse_rupees(params[:amount]) or return redirect_to(bills_path, alert: "Enter a valid amount.")
    return redirect_to(bills_path, alert: "Approve this amount with your passkey or a 2FA code.") unless step_up_ok?(amount, "bill", nil)
    res = run_once do
      bp = BillsService.pay!(user: current_user, mode: current_mode, biller_code: params[:biller], consumer_number: params[:consumer].to_s.strip,
                             amount_minor: amount, customer_name: params[:customer_name].to_s[0, 80].presence)
      AuditLog.record!("bill.paid", subject: bp.public_id, amount_minor: amount, biller: bp.biller_code)
      [200, { "biller" => bp.biller_name }]
    rescue BillsService::Error => e
      [422, { "error" => e.message }]
    end
    res.status == 200 ? redirect_to(bills_path, notice: "Paid #{Books.fmt(amount)} to #{res.body['biller']}. Receipt arrives when the biller confirms.") : redirect_to(bills_path, alert: res.body["error"])
  end
end
