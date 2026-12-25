module Api
  module V1
    module Mobile
      # Enroll (unsigned: authenticated by the enrollment ticket + proofs of possession), list,
      # revoke, and re-attest devices.
      class DevicesController < BaseController
        skip_before_action :verify_signed_request!, only: :create

        def create
          res = ::Mobile::Enrollment.enroll!(params: enroll_params, ip: request.remote_ip)
          render json: res, status: :created
        rescue ::Mobile::Enrollment::Error => e
          render_error(e.http, e.http == 401 ? "authentication_error" : "invalid_request", e.message, code: e.code)
        end

        def index
          devices = policy_scope(MobileDevice).active.order(last_seen_at: :desc).limit(20)
          render json: { object: "list", data: devices.map { _1.as_api(current: @device) } }
        end

        # Revoking THIS device is a sign-out; revoking another one needs biometric presence.
        def destroy
          target = policy_scope(MobileDevice).active.find_by!(public_id: params[:id])
          authorize target, :destroy?
          return if target.id != @device.id && require_presence!("Confirm to sign out #{target.label}")
          target.revoke!(reason: target.id == @device.id ? "signed_out" : "revoked_by_#{@device.public_id}")
          Notification.notify!(@user, "security", "#{target.label} was signed out") if target.id != @device.id
          render json: { id: target.public_id, status: "revoked" }
        end

        # Fresh platform attestation for this device; requestHash = sha256hex("attest|" + QP-Nonce).
        def attest
          signals = ::Mobile::RiskPolicy.normalize(params[:signals] || @device.signals)
          att = ::Mobile::Attestation.verify(platform: @device.platform, challenge: nil, device_public_key: @device.device_public_key,
                                             request_hash: ::Mobile::Signature.sha256_hex("attest|#{@nonce}"), key_attestation: nil,
                                             integrity: params[:integrity]&.permit(:provider, :token, :key_id)&.to_h, signals:, device: @device)
          if att[:reject]
            ::Mobile::RiskPolicy.update!(@device, signals, verdict: "failed", attested: true)
            return render_error(422, "invalid_request", "attestation failed: #{att[:reason]}", code: "attestation_failed")
          end
          @device.update!(attestation: att[:details], attested_at: Time.current, app_attest_counter: att[:app_attest_counter] || @device.app_attest_counter,
                          app_attest_key_id: att[:app_attest_key_id] || @device.app_attest_key_id)
          level = ::Mobile::RiskPolicy.update!(@device, signals, verdict: att[:verdict], attested: true)
          render json: { attestation_verdict: att[:verdict], risk_level: level, security_level: @device.security_level }
        end

        private

        def enroll_params
          p = params.permit(:enrollment_token, :platform, :model, :os_version, :app_version, :device_public_key, :presence_public_key, :proof, :presence_proof,
                            key_attestation: { device: [], presence: [] }, integrity: %i[provider token key_id], push: %i[provider token])
          p.to_h.merge(signals: params[:signals]).with_indifferent_access
        end
      end
    end
  end
end
