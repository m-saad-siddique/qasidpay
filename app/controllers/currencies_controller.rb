# Multi-currency wallets: balances per currency, firm FX quote (60 s), convert or send abroad-style.
class CurrenciesController < ApplicationController
  rate_limit to: 30, within: 1.minute, only: :quote, by: -> { current_user.id }, with: -> { redirect_to currencies_path, alert: "Too many quotes - wait a minute." }
  def show
    @balances = FxService.balances(current_user, current_mode)
    @quote = current_user.then { FxQuote.where(user: _1, mode: current_mode, status: "open").find_by(public_id: params[:quote]) } if params[:quote]
    @idempotency_key = SecureRandom.uuid
  end

  def quote
    sell = parse_rupees(params[:amount]) or return redirect_to(currencies_path, alert: "Enter a valid amount.")
    recipient = params[:recipient].presence&.then { User.find_by_handle_or_contact(_1) or return redirect_to(currencies_path, alert: "No QasidPay user #{_1}") }
    q = FxService.quote!(user: current_user, mode: current_mode, sell_currency: params[:sell].to_s, buy_currency: params[:buy].to_s, sell_minor: sell, recipient:)
    redirect_to currencies_path(quote: q.public_id)
  rescue FxService::Error, ArgumentError => e
    redirect_to currencies_path, alert: e.message
  end

  def execute
    q = FxQuote.where(user: current_user, mode: current_mode).find_by!(public_id: params[:quote])
    pkr_value = FxService.pkr_value(q)
    # W8: a send to another person is scored (FxService.execute!); a step-up is answered with the 2FA code.
    context = money_out_context(pkr_value, "fx", q.recipient_id) or
      return redirect_to(currencies_path(quote: q.public_id), alert: "Approve this amount with your passkey or a 2FA code.")
    res = run_once do
      FxService.execute!(quote: q, user: current_user, context:)
      AuditLog.record!("fx.executed", subject: q.public_id, sell: q.sell_minor, sell_currency: q.sell_currency, buy: q.buy_minor, buy_currency: q.buy_currency)
      [200, { "ok" => true }]
    rescue FxService::RiskRefused => e
      [422, { "error" => money_out_alert(e.code, e.message), "code" => e.code }]
    rescue FxService::Error, Ledger::InsufficientFunds => e
      [422, { "error" => e.is_a?(Ledger::InsufficientFunds) ? "not enough #{q.sell_currency} balance" : e.message }]
    end
    if res.status == 200 then redirect_to currencies_path, notice: "Converted #{Books.fmt(q.sell_minor, q.sell_currency)} → #{Books.fmt(q.buy_minor, q.buy_currency)}."
    elsif res.body["code"] == "step_up_required" then redirect_to currencies_path(quote: q.public_id), alert: res.body["error"]
    else redirect_to currencies_path, alert: res.body["error"]
    end
  end
end
