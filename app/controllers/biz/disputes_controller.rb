module Biz
  class DisputesController < BaseController
    def index = (@disputes = merchant.disputes.where(mode: current_mode).includes(:payment_intent).order(id: :desc).limit(50))
    def show = (@dispute = policy_scope(Dispute).find_by!(public_id: params[:id]))

    def evidence
      d = policy_scope(Dispute).find_by!(public_id: params[:id])
      DisputesService.submit_evidence!(dispute: d, evidence: params.permit(*Dispute::EVIDENCE_FIELDS).to_h, submit: params[:submit_now] == "1")
      AuditLog.record!("dispute.evidence", subject: d.public_id, submitted: params[:submit_now] == "1")
      redirect_to biz_dispute_path(d.public_id), notice: params[:submit_now] == "1" ? "Evidence submitted to the network." : "Draft saved."
    rescue DisputesService::Error => e
      redirect_to biz_dispute_path(params[:id]), alert: e.message
    end

    def accept
      d = policy_scope(Dispute).find_by!(public_id: params[:id])
      DisputesService.accept!(dispute: d)
      AuditLog.record!("dispute.accepted", subject: d.public_id)
      redirect_to biz_disputes_path, notice: "Dispute accepted - the customer has been refunded."
    rescue DisputesService::Error => e
      redirect_to biz_dispute_path(params[:id]), alert: e.message
    end
  end
end
