class ScheduledTransfersController < ApplicationController
  def index
    @orders = current_user.scheduled_transfers.where(mode: current_mode).includes(:beneficiary, :recipient).order(:status, :next_run_on)
    @beneficiaries = current_user.beneficiaries.where.not(verified_at: nil)
  end

  def create
    amount = parse_rupees(params[:amount]) or return redirect_to(scheduled_transfers_path, alert: "Enter a valid amount.")
    ben = params[:beneficiary].presence&.then { current_user.beneficiaries.find_by!(public_id: _1) }
    payee = ben ? "ben:#{ben.id}" : User.find_by_handle_or_contact(params[:recipient])&.then { "user:#{_1.id}" }
    # W8: a standing order is money-out set up now and paid later by a job: step-up above the threshold
    # (or when the behaviour score asks) and the score happen HERE (ScheduledTransfersService.create!).
    context = money_out_context(amount, "standing_order", payee) or
      return redirect_to(scheduled_transfers_path, alert: "Approve this amount with your passkey or a 2FA code.")
    so = ScheduledTransfersService.create!(user: current_user, mode: current_mode, amount_minor: amount, frequency: params[:frequency].to_s,
      start_on: params[:start_on], end_on: params[:end_on], beneficiary: ben, recipient_handle: (params[:recipient] unless ben), note: params[:note], context:)
    AuditLog.record!("standing_order.created", subject: so.public_id, amount_minor: amount, frequency: so.frequency)
    redirect_to scheduled_transfers_path, notice: "Scheduled: #{Books.fmt(amount)} #{so.frequency} to #{so.payee_label}"
  rescue ScheduledTransfersService::Refused => e
    redirect_to scheduled_transfers_path(step_up: (1 if e.code == "step_up_required")), alert: money_out_alert(e.code, e.message)
  rescue ScheduledTransfersService::Error => e
    redirect_to scheduled_transfers_path, alert: e.message
  end

  def cancel
    so = current_user.scheduled_transfers.find_by!(public_id: params[:id])
    so.with_lock { so.update!(status: "canceled") if so.status == "active" }
    redirect_to scheduled_transfers_path, notice: "Standing order cancelled."
  end
end
