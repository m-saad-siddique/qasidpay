module Ops
  # KYC upgrade queue. "Approve" raises a maker-checker request; a SECOND ops user
  # approves it in Approvals, which changes the tier and closes the application.
  class KycApplicationsController < BaseController
    before_action :require_strong_session!, only: %i[request_approval reject]

    def index
      @apps = KycApplication.includes(:user, :ops_approval).order(Arel.sql("CASE status WHEN 'pending_review' THEN 0 WHEN 'pending_approval' THEN 1 ELSE 2 END"), id: :desc).limit(100)
    end

    def show
      @app = KycApplication.find_by!(public_id: params[:id])
      AuditLog.record!("kyc.viewed", subject: @app.public_id)   # PII access is logged
    end

    def request_approval
      app = KycApplication.find_by!(public_id: params[:id])
      return redirect_to(ops_kyc_application_path(app.public_id), alert: "You can't review your own application.") if app.user_id == current_user.id
      a = KycService.request_approval!(app:, by: current_user, reason: params[:reason].presence || "KYC documents verified")
      redirect_to ops_kyc_applications_path, notice: "Sent for second approval (#{a.public_id})."
    rescue KycService::Error, MakerChecker::Denied, ArgumentError => e
      redirect_to ops_kyc_application_path(params[:id]), alert: e.message
    end

    def reject
      app = KycApplication.find_by!(public_id: params[:id])
      KycService.reject!(app:, by: current_user, reason: params[:reason].presence || "documents could not be verified")
      redirect_to ops_kyc_applications_path, notice: "Application rejected."
    rescue KycService::Error => e
      redirect_to ops_kyc_application_path(params[:id]), alert: e.message
    end
  end
end
