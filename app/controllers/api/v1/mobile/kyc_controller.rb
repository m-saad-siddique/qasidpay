module Api
  module V1
    module Mobile
      # Biometric KYC (sandbox NADRA BVS): GET gives a liveness session with random challenges;
      # POST (presence required) sends identity + selfie + liveness + CNIC images.
      class KycController < BaseController
        IDENTITY = %i[full_name father_name cnic date_of_birth address cnic_issue_date occupation source_of_funds].freeze

        def show
          app = @user.kyc_applications.order(id: :desc).first
          render json: { tier: @user.kyc_tier, application: app && app_json(app),
                         liveness: (::Mobile::BiometricKyc.new_session(@user, @device) if @user.kyc_tier < 2) }
        end

        def create
          return if require_presence!("Confirm your identity check")
          app = ::Mobile::BiometricKyc.submit!(user: @user, device: @device, identity: params.require(:identity).permit(*IDENTITY).to_h,
                                               liveness_session: params.require(:liveness_session),
                                               biometrics: params.require(:biometrics).permit(:selfie_jpeg_b64, :document_front_jpeg_b64, :document_back_jpeg_b64,
                                                                                              liveness: [:score, :detector, :face_count, { passed: [] }]).to_h)
          render json: { application: app_json(app) }, status: :created
        rescue KycService::Error, ::Mobile::BiometricKyc::Error => e
          render_error(422, "invalid_request", e.message, code: "kyc_invalid")
        end

        private

        def app_json(a)
          { id: a.public_id, status: a.status, target_tier: a.target_tier, nadra_status: a.nadra_status, bvs_status: a.bvs_status,
            bvs_score: a.bvs_score, liveness_score: a.liveness_score, rejection_reason: a.rejection_reason, created: a.created_at.to_i }
        end
      end
    end
  end
end
