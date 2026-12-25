module Api
  module V1
    module Mobile
      # Push registration (fcm / apns / sandbox) and the sandbox push inbox the app polls.
      class PushController < BaseController
        def create
          provider = params.require(:provider).to_s.presence_in(::Mobile::Push::PROVIDERS) or raise ArgumentError, "provider must be one of #{::Mobile::Push::PROVIDERS.join(', ')}"
          @device.update!(push_provider: provider, push_token: params[:token].to_s[0, 4096].presence)
          render json: { provider:, registered: true }
        end

        def inbox
          render json: { object: "list", data: ::Mobile::Push.inbox!(@device, after: params[:after].to_i) }
        end
      end
    end
  end
end
