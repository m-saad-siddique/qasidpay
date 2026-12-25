module Api
  module V1
    module Mobile
      # Public bootstrap values for the app (no secrets): versions, thresholds, attestation mode.
      class ConfigController < BaseController
        skip_before_action :verify_signed_request!

        def show
          response.set_header("Cache-Control", "public, max-age=300")
          render json: {
            api_version: LATEST_VERSION, server_time: Time.now.to_i,
            signing: { version: ::Mobile::Signature::VERSION, alg: "ES256", window_s: ::Mobile::Signature::WINDOW },
            step_up_threshold_minor: User::STEP_UP_THRESHOLD, access_ttl_s: ::Mobile::TokenService::ACCESS_TTL.to_i,
            attestation: { mode: ::Mobile::Attestation.mode, android: { package: ::Mobile::PlayIntegrity.package,
                                                                       cloud_project_number: ENV.fetch("PLAY_INTEGRITY_PROJECT_NUMBER", "0"),
                                                                       play_integrity: ::Mobile::PlayIntegrity.configured? },
                           ios: { app_id: ::Mobile::AppAttest.app_id } },
            kyc: { liveness_challenges: ::Mobile::BiometricKyc::CHALLENGES },
            push: { providers: ::Mobile::Push::PROVIDERS, fcm: ::Mobile::Push::Fcm.configured?, apns: ::Mobile::Push::Apns.configured? }
          }
        end
      end
    end
  end
end
