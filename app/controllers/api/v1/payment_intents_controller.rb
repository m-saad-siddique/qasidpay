module Api
  module V1
    class PaymentIntentsController < BaseController
      before_action :authenticate_merchant!, except: :confirm
      before_action :authenticate_user!, only: :confirm

      def create
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          dest = params.dig(:transfer_data, :destination).presence&.then { @merchant.connected_accounts.find_by(public_id: _1) or raise PaymentsService::Error.new("parameter_invalid", "transfer_data.destination is not one of your connected accounts", 400) }
          pi, secret = PaymentsService.create!(merchant: @merchant, mode: @mode, amount_minor: params.require(:amount),
            description: params[:description].to_s[0, 200].presence, metadata: safe_metadata,
            capture_method: params[:capture_method].presence || "automatic", application_fee_minor: params[:application_fee_amount] || 0,
            destination: dest, customer_email: params[:receipt_email].to_s[0, 120].presence)
          [201, pi.as_api_json.merge(client_secret: secret)]
        rescue PaymentsService::Error => e
          [e.http, error_body("invalid_request", e.message, code: e.code)]
        end
      end

      # W3: conditional GET. Pollers (e.g. waiting for settlement finality) send
      # If-None-Match and get a body-less 304 until the intent or its chain receipt changes.
      def show
        pi = scope.includes(chain_settlements: :chain_tx).find_by!(public_id: params[:id])
        stamps = [pi.updated_at, *pi.chain_settlements.flat_map { [_1.updated_at, _1.chain_tx&.updated_at] }].compact
        render(json: pi.as_api_json) if stale?(etag: ["pi/v1", pi.id, stamps.map { _1.to_f }], last_modified: stamps.max)
      end

      def index
        limit = params.fetch(:limit, 10).to_i.clamp(1, 100)
        rel = scope.order(id: :desc).includes(:payment_link, :invoice, :transfer_destination, chain_settlements: :chain_tx)   # settlement receipt per row: no N+1
        rel = rel.where("id < ?", scope.find_by!(public_id: params[:starting_after]).id) if params[:starting_after]
        rel = rel.where(status: params[:status]) if params[:status].present?   # W4 filter
        rows = rel.limit(limit + 1).to_a                                       # W4: has_more without a COUNT
        render json: { object: "list", data: rows.first(limit).map(&:as_api_json), has_more: rows.size > limit, url: request.path }
      end

      def cancel
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          [200, PaymentsService.cancel!(intent: scope.find_by!(public_id: params[:id])).as_api_json]
        rescue PaymentsService::Error => e
          [e.http, error_body("invalid_request", e.message, code: e.code)]
        end
      end

      def refund
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          r = PaymentsService.refund!(intent: scope.find_by!(public_id: params[:id]), amount_minor: params[:amount],
                                      reason: params[:reason].presence || "requested_by_customer", note: params[:note])
          [201, r.as_api_json]
        rescue PaymentsService::Error => e
          [e.http, error_body("invalid_request", e.message, code: e.code)]
        end
      end

      # W4 manual capture: amount_to_capture <= amount_capturable (the rest is released).
      def capture
        idempotent("merchant:#{@merchant.id}:#{@mode}") do
          [200, PaymentsService.capture!(intent: scope.find_by!(public_id: params[:id]), amount_minor: params[:amount_to_capture].presence).as_api_json]
        rescue PaymentsService::Error => e
          [e.http, error_body("invalid_request", e.message, code: e.code)]
        end
      end

      # Customer (wallet app) pays. Needs the client secret the merchant gave it.
      # W8: NOT behaviour-scored, on purpose (as the hosted checkout): the KYB'd merchant created the
      # intent and fixed its amount; the payer only approves it. See CheckoutsController.
      def confirm
        pi = PaymentIntent.find_by!(public_id: params[:id])
        return render_error(404, "invalid_request", "No such payment") unless pi.secret_matches?(params[:client_secret].to_s.split("_secret_").last)
        idempotent("user:#{@user.id}") do
          [200, PaymentsService.confirm!(intent: pi, customer: @user).as_api_json]
        rescue PaymentsService::Error => e
          [e.http, error_body("card_error", e.message, code: e.code)]
        end
      end

      private

      def scope = @merchant.payment_intents.where(mode: @mode)

      # Merchant metadata: at most 20 scalar keys, bounded sizes. Never permit!.
      def safe_metadata
        md = params[:metadata]
        return {} unless md.is_a?(ActionController::Parameters)
        md.permit(*md.keys.first(20)).to_h.to_h { |k, v| [k.to_s[0, 40], v.to_s[0, 500]] }
      end
    end
  end
end
