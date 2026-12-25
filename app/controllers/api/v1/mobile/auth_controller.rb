module Api
  module V1
    module Mobile
      # Sign-in on a new phone -> a single-use enrollment ticket (PROTOCOL §4). Nothing here is a
      # session or an access token: the ticket can only be used to enroll a hardware key pair.
      class AuthController < BaseController
        skip_before_action :verify_signed_request!

        # The WebAuthn assertion as the platform hands it over (PublicKeyCredential.toJSON()).
        # Mobile controllers are exempt from ApiParamGuard, so this is the shape check: anything else
        # (a JSON array / number / string, a nested "response" that is not an object, non-string
        # fields, a huge blob) is a 400 credential_invalid BEFORE it reaches the webauthn gem.
        # W8 fuzz fz-06 found the 500 this replaces (a JSON array reached `.to_h`).
        CREDENTIAL_MAX = 16.kilobytes
        CREDENTIAL_STRINGS = %w[type id rawId].freeze
        RESPONSE_STRINGS = %w[clientDataJSON authenticatorData signature].freeze
        CredentialInvalid = Class.new(StandardError)

        def password
          render json: ::Mobile::Enrollment.sign_in_password!(email: params.require(:email), password: params.require(:password),
                                                               otp: params[:otp], ip: request.remote_ip)
        rescue ::Mobile::Enrollment::Error => e
          render_error(e.http, "authentication_error", e.message, code: e.code)
        end

        def passkey_options
          render json: ::Mobile::Enrollment.passkey_options
        end

        def passkey
          state = params.require(:passkey_state)
          return credential_invalid!("passkey_state must be a string") unless state.is_a?(String)
          render json: ::Mobile::Enrollment.sign_in_passkey!(state:, ip: request.remote_ip, credential: passkey_credential)
        rescue CredentialInvalid => e
          credential_invalid!(e.message)
        rescue ::Mobile::Enrollment::Error => e
          render_error(e.http, "authentication_error", e.message, code: e.code)
        end

        private

        def credential_invalid!(message) = render_error(400, "invalid_request", message, code: "credential_invalid")

        def passkey_credential
          raw = params.require(:credential_json)
          cred = case raw
                 when String
                   raise CredentialInvalid, "credential_json is too large" if raw.bytesize > CREDENTIAL_MAX
                   begin
                     JSON.parse(raw, max_nesting: 8)
                   rescue JSON::ParserError, JSON::NestingError
                     raise CredentialInvalid, "credential_json is not JSON"
                   end
                 when ActionController::Parameters then raw.to_unsafe_h.to_h
                 end
          raise CredentialInvalid, "credential_json must be a JSON object (PublicKeyCredential)" unless cred.is_a?(Hash)
          resp = cred["response"]
          ok = CREDENTIAL_STRINGS.all? { cred[_1].is_a?(String) && !cred[_1].empty? } && resp.is_a?(Hash) &&
               RESPONSE_STRINGS.all? { resp[_1].is_a?(String) && !resp[_1].empty? } &&
               (resp["userHandle"].nil? || resp["userHandle"].is_a?(String)) &&
               (cred["authenticatorAttachment"].nil? || cred["authenticatorAttachment"].is_a?(String)) &&
               (cred["clientExtensionResults"].nil? || cred["clientExtensionResults"].is_a?(Hash))
          raise CredentialInvalid, "credential_json is not a passkey assertion" unless ok
          cred.slice("type", "id", "rawId", "authenticatorAttachment", "clientExtensionResults")
              .merge("response" => resp.slice("clientDataJSON", "authenticatorData", "signature", "userHandle"))
        end
      end
    end
  end
end
