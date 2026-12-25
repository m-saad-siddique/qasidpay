# Hosted invoice: /i/<token> (unguessable token, not the public id) + QR.
class InvoicePagesController < ApplicationController
  layout "auth"
  skip_before_action :require_authentication
  rate_limit to: 20, within: 1.minute, only: :create, with: -> { redirect_to invoice_page_path(params[:token]), alert: "Too many attempts - wait a minute." }
  before_action { @invoice = Invoice.includes(:merchant).find_by!(token: params[:token]) }

  def show; end

  def create
    pi, secret = InvoicesService.intent_for!(@invoice)
    redirect_to checkout_path(pi.public_id, secret:)
  rescue InvoicesService::Error, PaymentsService::Error => e
    redirect_to invoice_page_path(@invoice.token), alert: e.message
  end
end
