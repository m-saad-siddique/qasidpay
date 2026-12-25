module Api
  module V1
    module Mobile
      # Refresh = rotation with reuse detection (PROTOCOL §3). Signed by the device key but carries
      # no access token (ath "-"), so a refresh token copied off the phone is useless elsewhere.
      class TokensController < BaseController
        skip_before_action :verify_signed_request!, only: :refresh
        # (one block: once the signature check has answered, Rails runs no further before_action)
        before_action(only: :refresh) { verify_signed_request!(token: false); revoke_leaked_refresh_token! }

        def refresh
          if ::Mobile::TokenService.unlock_required?(device: @device, raw: params.require(:refresh_token))
            require_presence!("Unlock QasidPay with your fingerprint or face")
            return if performed?
          end
          pair = ::Mobile::TokenService.refresh!(device: @device, raw: params.require(:refresh_token))
          render json: pair.except(:record)
        rescue ::Mobile::TokenService::Reused => e
          auth_error("refresh_token_reused", e.message)
        rescue ::Mobile::TokenService::Expired => e
          auth_error("refresh_token_expired", e.message)
        rescue ::Mobile::TokenService::Conflict => e
          render_error(409, "invalid_request", e.message, code: "refresh_conflict")
        rescue ::Mobile::TokenService::Invalid => e
          auth_error("refresh_token_invalid", e.message)
        end

        # PROTOCOL §3: a live refresh token presented without its device's signature (unknown device,
        # signature by another key) has left the phone => revoke its device + family. The caller still
        # gets the same 401 it got before (nothing to learn from the answer).
        LEAK_CODES = %w[device_unknown signature_invalid].freeze
        def revoke_leaked_refresh_token!
          return unless performed? && LEAK_CODES.include?(@auth_error_code)
          raw = params[:refresh_token]
          return unless raw.is_a?(String) && raw.start_with?("qprt_") && raw.bytesize <= 100
          ::Mobile::TokenService.leaked!(raw, presented_device_id: request.headers["QP-Device"], why: "presented with #{@auth_error_code}")
        end

        # Sign out on this phone: the device and every token of its family are revoked.
        def revoke
          @device.revoke!(reason: "signed_out")
          render json: { id: @device.public_id, status: "revoked" }
        end
      end
    end
  end
end
