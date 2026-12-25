module Api
  module V1
    module Mobile
      # Money requests: list, create, pay (money-out, presence above the threshold), decline.
      class RequestsController < BaseController
        def index
          incoming = PaymentRequest.open_for(@user).where(mode: @mode).includes(:requester).order(id: :desc).limit(30)
          outgoing = PaymentRequest.where(requester: @user, mode: @mode).includes(:payer).order(id: :desc).limit(30)
          render json: { incoming: incoming.map { row(_1) }, outgoing: outgoing.map { row(_1) } }
        end

        def create
          r = RequestsService.create!(requester: @user, amount_minor: amount_param, mode: @mode, note: params[:note].to_s[0, 80], payer_handle: params[:from].presence)
          render json: row(r).merge(payload: "#{ENV.fetch('APP_ORIGIN', 'https://localhost:8443')}/r/#{r.token}"), status: :created
        rescue RequestsService::Error => e
          render_error(422, "invalid_request", e.message, code: "request_invalid")
        end

        def pay
          req = PaymentRequest.find_by!(token: params[:id].to_s)
          authorize req, :pay?
          return if money_out_guard!(req.amount_minor)
          idempotent("mobile:#{@user.id}") do
            t = RequestsService.pay!(request: req, payer: @user, context: risk_context)
            [201, { id: t.public_id, object: "transfer", amount_minor: t.amount_minor, to: person(req.requester), status: t.status, request: req.token }]
          rescue TransfersService::Rejected => e
            risk_answer(e.code) || [422, error_body("transfer_error", e.message, code: e.code)]
          rescue RequestsService::Error => e
            [422, error_body("transfer_error", e.message, code: "request_invalid")]
          end
        end

        def decline
          req = PaymentRequest.find_by!(token: params[:id].to_s)
          authorize req, :decline?
          req.update!(status: "declined")
          render json: row(req)
        end

        private

        def row(r)
          { token: r.token, amount_minor: r.amount_minor, note: r.note, status: r.payable? || r.status != "open" ? r.status : "expired",
            requester: r.requester && person(r.requester), payer: r.payer && person(r.payer), expires: r.expires_at.to_i, created: r.created_at.to_i }
        end
      end
    end
  end
end
