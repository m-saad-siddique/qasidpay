module Ops
  # Four-eyes queue: request a dangerous action, another ops user approves it.
  # Requesting and deciding both need a session that passed a second factor.
  class ApprovalsController < BaseController
    before_action :require_strong_session!, only: %i[create approve reject]

    def index
      @pending = OpsApproval.pending.includes(:requested_by).order(:created_at)
      @recent = OpsApproval.where.not(status: "pending").includes(:requested_by, :decided_by).order(updated_at: :desc).limit(20)
      @failed_batches = SettlementBatch.where(status: "failed").includes(:merchant).order(id: :desc).limit(10)
      @freezes = MoneyOutFreeze.active.order(:id)                                                           # W8 layers
      @breakers = MerchantBreaker.where.not(state: "closed").includes(:merchant).order(tripped_at: :desc).limit(20)   # W8 layers
    end

    def create
      a = MakerChecker.request!(action: params[:approval_action], params: params.fetch(:p, {}).permit(:journal_entry_id, :batch_id, :mode, :email, :to_tier, :freeze_id),
                                reason: params[:reason], by: current_user)
      redirect_to ops_approvals_path, notice: "Requested #{a.public_id}. Another ops user must approve it."
    rescue MakerChecker::Denied, ActiveRecord::RecordInvalid, ActiveRecord::RecordNotFound, ArgumentError, TypeError => e
      redirect_back fallback_location: ops_approvals_path, alert: "Request refused: #{e.message}"
    end

    def approve
      authorize OpsApproval.find(params[:id]), :approve?   # W6: four eyes in the policy too
      a = MakerChecker.approve!(params[:id], by: current_user)
      redirect_to ops_approvals_path, (a.status == "executed" ? :notice : :alert) => "#{a.public_id}: #{a.status} #{a.result.to_json[0, 160]}"
    rescue MakerChecker::Denied => e
      redirect_to ops_approvals_path, alert: e.message
    end

    def reject
      authorize OpsApproval.find(params[:id]), :reject?
      a = MakerChecker.reject!(params[:id], by: current_user, note: params[:note])
      redirect_to ops_approvals_path, notice: "#{a.public_id} rejected."
    rescue MakerChecker::Denied => e
      redirect_to ops_approvals_path, alert: e.message
    end
  end
end
