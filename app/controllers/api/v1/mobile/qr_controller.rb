module Api
  module V1
    module Mobile
      # Scan & pay. The QR formats are the web's: /to/<handle>?a=<signed amount>, /m/<merchant>,
      # /r/<request token> (or a bare @handle). Only links to OUR origin are followed. The server
      # resolves the code (a signed amount the app cannot change); paying a merchant is money-out.
      class QrController < BaseController
        def resolve
          kind, *args = parse(params.require(:payload).to_s.strip)
          case kind
          when :user
            u = User.find_by(handle: args[0].to_s.downcase)
            return not_ours if u.nil? || u.closed?
            return render_error(422, "invalid_request", "That's your own QR code", code: "own_qr") if u.id == @user.id
            fixed = SignedAmount.read(args[1])
            render json: { type: "user", **person(u), amount_minor: fixed&.dig("a"), note: fixed&.dig("n").presence, signed_amount: (args[1] if fixed) }
          when :merchant
            m = Merchant.find_by(public_id: args[0]) or return not_ours
            render json: { type: "merchant", merchant_id: m.public_id, name: m.name }
          when :request
            r = PaymentRequest.includes(:requester).find_by(token: args[0]) or return not_ours
            return render_error(422, "invalid_request", "This request is #{r.status}", code: "request_closed") unless r.payable?
            render json: { type: "request", token: r.token, amount_minor: r.amount_minor, note: r.note, requester: person(r.requester), mine: r.requester_id == @user.id }
          else not_ours
          end
        end

        def pay
          amount = amount_param
          return if money_out_guard!(amount)
          merchant = Merchant.find_by!(public_id: params.require(:merchant_id).to_s)
          context = risk_context
          idempotent("mobile:#{@user.id}") do
            # W8 behaviour score for a shop payment, under the payer's money-out lock (Mobile::MoneyOutRisk).
            out = ActiveRecord::Base.transaction(requires_new: true) do
              ::Mobile::MoneyOutRisk.serialize!(@user)
              risk = RiskEngine.assess_merchant_payment(sender: @user, merchant:, amount_minor: amount, context:)
              next risk if %i[block step_up].include?(risk.action)   # returned, not raised: its RiskAlert commits
              service_result(created: true) do
                pi, = PaymentsService.create!(merchant:, mode: @mode, amount_minor: amount, description: "QR payment")
                pi = PaymentsService.confirm!(intent: pi, customer: @user)
                AuditLog.record!("mobile.qr_pay", subject: pi.public_id, user: @user, amount_minor: amount, device: @device.public_id)
                { id: pi.public_id, object: "payment", status: pi.status, amount_minor: pi.amount_minor, merchant: { id: merchant.public_id, name: merchant.name }, created: pi.created_at.to_i }
              end
            end
            next out unless out.is_a?(RiskEngine::Decision)
            risk_answer(out.action == :step_up ? "step_up_required" : "risk_#{out.rule}")
          end
        end

        private

        def not_ours = render_error(422, "invalid_request", "That isn't a QasidPay code", code: "unknown_qr")

        def parse(input)
          return [:user, input.delete_prefix("@")] if input.match?(/\A@?[a-z0-9_.]{3,20}\z/i)
          uri = URI.parse(input)
          return [nil] unless uri.is_a?(URI::HTTPS) && own_host?(uri)
          case uri.path
          when %r{\A/to/([a-z0-9_.]{3,20})\z}i then [:user, $1, Rack::Utils.parse_query(uri.query.to_s)["a"]]
          when %r{\A/m/([A-Za-z0-9_]{6,40})\z} then [:merchant, $1]
          when %r{\A/r/([A-Za-z0-9_-]{16,40})\z} then [:request, $1]
          else [nil]
          end
        rescue URI::InvalidURIError
          [nil]
        end

        def own_host?(uri)
          origin = URI(ENV.fetch("APP_ORIGIN", "https://localhost:8443"))
          uri.host == origin.host && (uri.port == origin.port || uri.host == "localhost")
        end
      end
    end
  end
end
