module Api
  module V1
    module Mobile
      # My receive QR: the web's /to/<handle> link, optionally with a SIGNED amount (the payer's app
      # shows it fixed; it cannot be edited without breaking the signature).
      class ReceiveController < BaseController
        def show
          amount = params[:amount_minor].present? ? amount_param : nil
          url = "#{ENV.fetch('APP_ORIGIN', 'https://localhost:8443')}/to/#{@user.handle}"
          url += "?a=#{CGI.escape(SignedAmount.sign(amount, params[:note].to_s[0, 60]))}" if amount
          render json: { payload: url, handle: @user.handle, name: @user.full_name, amount_minor: amount }
        end
      end
    end
  end
end
