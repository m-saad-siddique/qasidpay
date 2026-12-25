module Biz
  class InvoicesController < BaseController
    def index = (@invoices = merchant.invoices.where(mode: current_mode, subscription_id: nil).order(id: :desc).limit(50))

    def create
      items = Array(params[:items]).first(20).map { |i| { "description" => i[:description], "amount" => parse_rupees(i[:amount]) } }.select { _1["amount"] }
      inv = InvoicesService.create!(merchant:, mode: current_mode, items:, due_date: params[:due_date], customer_email: params[:customer_email],
                                    customer_name: params[:customer_name], customer_handle: params[:customer_handle].presence, memo: params[:memo])
      AuditLog.record!("invoice.created", subject: inv.public_id, amount_minor: inv.amount_minor)
      redirect_to biz_invoices_path, notice: "Invoice #{inv.number} sent."
    rescue InvoicesService::Error => e
      redirect_to biz_invoices_path, alert: e.message
    end

    def void
      InvoicesService.void!(policy_scope(Invoice).find_by!(public_id: params[:id]))
      redirect_to biz_invoices_path, notice: "Invoice voided."
    rescue InvoicesService::Error => e
      redirect_to biz_invoices_path, alert: e.message
    end
  end
end
