module Api
  module V1
    class TransfersController < BaseController
      before_action :authenticate_user!

      def create
        mode = params[:livemode] == false || params[:mode] == "test" ? "test" : "live"
        idempotent("user:#{@user.id}") do
          amount = Integer(params.require(:amount))
          stepped_up = false
          if amount > User::STEP_UP_THRESHOLD
            next [403, error_body("step_up_required", "2FA code (otp) required above #{User::STEP_UP_THRESHOLD}", code: "otp_required")] unless @user.totp_enabled && @user.verify_totp!(params[:otp])
            stepped_up = true
          elsif params[:otp].present?
            stepped_up = @user.totp_enabled && @user.verify_totp!(params[:otp])   # W8: answers a behaviour step-up
          end
          t = TransfersService.send_money!(sender: @user, recipient_handle: params.require(:to), amount_minor: amount,
                                           note: params[:note].to_s[0, 140], mode:,
                                           context: BehaviourRisk.context(channel: "api", session: Current.session, step_up_passed: stepped_up, mode:))
          [201, { id: t.public_id, object: "transfer", amount: t.amount_minor, status: t.status, to: t.recipient.email_address, created: t.created_at.to_i }]
        rescue TransfersService::Rejected => e
          next [403, error_body("step_up_required", e.message, code: "otp_required")] if e.code == "step_up_required"
          [e.code == "insufficient_funds" ? 402 : 422, error_body("transfer_error", e.message, code: e.code)]
        end
      end
    end
  end
end
