module Api
  module V1
    module Mobile
      # P2P send. Idempotency-Key required; presence (biometric over this exact body) above the
      # step-up threshold; risk + cool-off enforced first, then the W8 behaviour score (risk_context)
      # under the wallet lock. Money moves only in TransfersService.
      class TransfersController < BaseController
        def create
          amount = amount_param
          to = params.require(:to).to_s
          # A QR with a SIGNED amount (receive QR "?a=") is enforced here, not only in the app UI.
          if params[:signed_amount].present?
            fixed = SignedAmount.read(params[:signed_amount].to_s)
            unless fixed && fixed["a"] == amount
              return render_error(422, "invalid_request", "The amount does not match the signed QR code", code: "signed_amount_mismatch")
            end
          end
          return if money_out_guard!(amount)
          idempotent("mobile:#{@user.id}") do
            t = TransfersService.send_money!(sender: @user, recipient_handle: to, amount_minor: amount, note: params[:note].to_s[0, 140], mode: @mode,
                                             context: risk_context)
            AuditLog.record!("mobile.transfer", subject: t.public_id, user: @user, amount_minor: amount, device: @device.public_id)
            [201, { id: t.public_id, object: "transfer", amount_minor: t.amount_minor, to: person(t.recipient), status: t.status, created: t.created_at.to_i }]
          rescue TransfersService::Rejected => e
            risk_answer(e.code) || [e.code == "insufficient_funds" ? 402 : 422, error_body("transfer_error", e.message, code: e.code)]
          end
        end
      end
    end
  end
end
