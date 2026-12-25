class CreditsController < ApplicationController
  def show
    @line = CreditService.line_for(current_user, current_mode)
    @history = @line.receivable.postings.includes(:journal_entry).order(id: :desc).limit(8)
    @key, @repay_key = SecureRandom.uuid, SecureRandom.uuid   # one-time keys: a double tap draws/repays once
  end

  # W8: NOT behaviour-scored: a credit draw / repay moves money between the user's own credit line
  # and wallet; nothing leaves the user here.
  def create
    amount = parse_rupees(params[:amount]) or return redirect_to(credit_path, alert: "Enter an amount")
    repay = params[:op] == "repay"
    res = Idempotency.run(scope: "user:#{current_user.id}", key: params[:idempotency_key], fingerprint: Idempotency.fingerprint(request)) do
      if repay
        CreditService.repay!(user: current_user, amount_minor: amount, mode: current_mode)
      else
        CreditService.draw!(user: current_user, amount_minor: amount, mode: current_mode)
      end
      [201, { "ok" => true }]
    rescue CreditService::Error => e
      [422, { "error" => e.message }]
    end
    return redirect_to(credit_path, alert: res.body["error"]) unless res.status == 201
    repay ? redirect_to(credit_path, notice: "Repaid ✓") : redirect_to(wallet_path, notice: "Rs #{amount / 100} added to your wallet from Pay later")
  rescue ArgumentError
    redirect_to credit_path, alert: "Please reload the page and try again."
  end
end
