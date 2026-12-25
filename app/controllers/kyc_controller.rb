# KYC upgrade (tier 1 -> 2 ...): form -> NADRA Verisys (sandbox) -> ops review + maker-checker.
class KycController < ApplicationController
  rate_limit to: 5, within: 1.hour, only: :create, by: -> { current_user.id }, with: -> { redirect_to kyc_path, alert: "Too many submissions - try again later." }
  def show
    @applications = current_user.kyc_applications.order(id: :desc).limit(5)
  end

  def create
    app = KycService.submit!(user: current_user, params: params.permit(:full_name, :father_name, :cnic, :date_of_birth, :address, :cnic_issue_date, :occupation, :source_of_funds).to_h.symbolize_keys)
    redirect_to kyc_path, app.status == "rejected" ? { alert: "NADRA check failed: #{app.rejection_reason}" } : { notice: "Submitted - we'll review it shortly." }
  rescue KycService::Error => e
    redirect_to kyc_path, alert: e.message
  end
end
