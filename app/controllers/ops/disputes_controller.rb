module Ops
  # Sandbox only: ops plays the card network and decides submitted disputes.
  class DisputesController < BaseController
    def index = (@disputes = Dispute.includes(:merchant, :payment_intent).order(id: :desc).limit(100))

    def resolve
      d = Dispute.find_by!(public_id: params[:id])
      return redirect_to(ops_disputes_path, alert: "Live disputes are decided by the network, not here.") unless d.mode == "test"
      DisputesService.resolve!(dispute: d, outcome: params[:outcome].presence_in(%w[won lost]) || raise(DisputesService::Error, "outcome"))
      AuditLog.record!("dispute.resolved_by_ops", subject: d.public_id, outcome: params[:outcome])
      redirect_to ops_disputes_path, notice: "Dispute #{params[:outcome]}."
    rescue DisputesService::Error => e
      redirect_to ops_disputes_path, alert: e.message
    end
  end
end
