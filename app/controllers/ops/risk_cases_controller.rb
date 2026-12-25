module Ops
  # Fraud / AML case queue. Freeze, release and STR need a second-factor session.
  class RiskCasesController < BaseController
    before_action :require_strong_session!, only: %i[freeze release file_str close]
    before_action :load_case, except: :index

    def index
      @cases = RiskCase.includes(:user, :merchant, :assigned_to).order(Arel.sql("CASE WHEN status IN ('open','frozen') THEN 0 ELSE 1 END"), id: :desc).limit(100)
      @unassigned = RiskAlert.where(status: "open", risk_case_id: nil).order(id: :desc).limit(30)
    end

    def show
      @alerts = @case.risk_alerts.order(id: :desc)
      @transfers = Transfer.where(sender_id: @case.user_id).order(id: :desc).limit(15) if @case.user_id
    end

    def freeze = act { RiskCasesService.freeze!(@case, by: current_user, reason: params[:note]) }
    def release = act { RiskCasesService.release!(@case, by: current_user, note: params[:note]) }
    def file_str = act { RiskCasesService.file_str!(@case, by: current_user, narrative: params[:note]) }
    def close = act { RiskCasesService.close!(@case, by: current_user, note: params[:note]) }
    def note = act { RiskCasesService.add_note!(@case, by: current_user, note: params[:note]) }

    private

    def load_case = (@case = RiskCase.find_by!(public_id: params[:id]))

    def act
      authorize @case, :act?   # W6: never act on a case about yourself
      yield
      redirect_to ops_risk_case_path(@case.public_id), notice: "Case #{@case.reload.status.humanize.downcase}."
    rescue RiskCasesService::Error => e
      redirect_to ops_risk_case_path(@case.public_id), alert: e.message
    end
  end
end
