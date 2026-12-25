module Api
  module V1
    module Mobile
      # Integrity signals (root/jailbreak, debugger, emulator, Frida/hooks): risk input only.
      class SignalsController < BaseController
        def create
          level = ::Mobile::RiskPolicy.update!(@device, ::Mobile::RiskPolicy.normalize(params.require(:signals)))
          render json: { risk_level: level, attestation_verdict: @device.attestation_verdict }
        end
      end
    end
  end
end
