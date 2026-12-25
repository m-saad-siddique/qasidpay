class TopupsController < ApplicationController
  rate_limit to: 10, within: 1.minute, only: :create, by: -> { current_user.id }

  def new; end

  def create
    amount = parse_rupees(params[:amount]) or return redirect_to(new_topup_path, alert: "Enter a valid amount.")
    BankingService.request_topup!(user: current_user, amount_minor: amount, iban: params[:iban], mode: current_mode)
    redirect_to wallet_path, notice: "Top-up requested. Waiting for the bank to confirm…"
  rescue BankingService::Error, BankClient::Error => e
    redirect_to new_topup_path, alert: e.message
  end
end
