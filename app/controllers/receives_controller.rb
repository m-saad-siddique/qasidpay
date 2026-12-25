class ReceivesController < ApplicationController
  def show
    @amount = parse_rupees(params[:amount]) if params[:amount].present?
    @url = quick_pay_url(current_user.handle, a: (SignedAmount.sign(@amount, params[:note]) if @amount))
  end
end
