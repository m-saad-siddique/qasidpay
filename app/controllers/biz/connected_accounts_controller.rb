module Biz
  class ConnectedAccountsController < BaseController
    def index
      @accounts = merchant.connected_accounts.order(:name)
      @transfers = ConnectTransfer.where(platform: merchant, mode: current_mode).includes(:destination).order(id: :desc).limit(20)
      @idempotency_key = SecureRandom.uuid
    end

    def create
      a = ConnectService.create_account!(platform: merchant, name: params[:name].to_s.strip[0, 80], email: params[:email].to_s.strip.presence,
                                         settlement_iban: params[:settlement_iban].to_s.delete(" ").upcase.presence, mcc: params[:mcc].presence || "5999", mode: current_mode)
      AuditLog.record!("connect.account_created", subject: a.public_id)
      redirect_to biz_connected_accounts_path, notice: "Connected account #{a.name} created."
    rescue ConnectService::Error, ActiveRecord::RecordInvalid => e
      redirect_to biz_connected_accounts_path, alert: e.message
    end

    def transfer
      dest = merchant.connected_accounts.find_by!(public_id: params[:id])
      amount = parse_rupees(params[:amount]) or return redirect_to(biz_connected_accounts_path, alert: "Enter a valid amount.")
      res = run_once do
        t = ConnectService.transfer!(platform: merchant, destination: dest, amount_minor: amount, mode: current_mode, description: params[:description])
        AuditLog.record!("connect.transfer", subject: t.public_id, amount_minor: amount)
        [200, {}]
      rescue ConnectService::Error, Ledger::InsufficientFunds => e
        [422, { "error" => e.is_a?(Ledger::InsufficientFunds) ? "your available balance is too low" : e.message }]
      end
      res.status == 200 ? redirect_to(biz_connected_accounts_path, notice: "Sent #{Books.fmt(amount)} to #{dest.name}.") : redirect_to(biz_connected_accounts_path, alert: res.body["error"])
    end
  end
end
