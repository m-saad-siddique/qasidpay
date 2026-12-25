module Biz
  class PaymentLinksController < BaseController
    def index = (@links = merchant.payment_links.where(mode: current_mode).order(id: :desc).limit(50))

    def create
      link = merchant.payment_links.create!(mode: current_mode, description: params[:description].to_s.strip[0, 200],
        amount_minor: params[:amount].presence&.then { parse_rupees(_1) || raise(ArgumentError, "invalid amount") },
        max_uses: params[:single_use] == "1" ? 1 : params[:max_uses].presence&.to_i, capture_method: params[:manual] == "1" ? "manual" : "automatic",
        expires_at: params[:expires_in_days].presence&.then { _1.to_i.clamp(1, 365).days.from_now })
      AuditLog.record!("payment_link.created", subject: link.public_id)
      redirect_to biz_payment_links_path, notice: "Link ready: #{payment_link_page_url(link.public_id)}"
    rescue ActiveRecord::RecordInvalid, ArgumentError => e
      redirect_to biz_payment_links_path, alert: e.message
    end

    def deactivate
      link = policy_scope(PaymentLink).find_by!(public_id: params[:id])
      link.with_lock { link.update!(status: "inactive") if link.status == "active" }
      redirect_to biz_payment_links_path, notice: "Link deactivated."
    end
  end
end
