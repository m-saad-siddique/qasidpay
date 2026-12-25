# Savings pots: named goals inside the wallet (still the customer's e-money, so
# safeguarded like the wallet), optional lock date and round-ups.
class PotsController < ApplicationController
  def index
    @pots = current_user.pots.where(mode: current_mode, status: "active").order(:created_at)
    @idempotency_key = SecureRandom.uuid
  end

  def create
    PotsService.create!(user: current_user, mode: current_mode, name: params[:name], goal_minor: params[:goal].presence&.then { parse_rupees(_1) },
                        locked_until: params[:locked_until].presence, round_up: params[:round_up] == "1")
    redirect_to pots_path, notice: "Pot created."
  rescue PotsService::Error, ActiveRecord::RecordInvalid => e
    redirect_to pots_path, alert: e.message
  end

  # W8: pots are NOT behaviour-scored: deposit/withdraw only move money between the user's own wallet
  # and pot (no payee, nothing leaves the user). There is no pot -> external path; money leaves only
  # through the wallet's scored money-out forms.
  def deposit = move(:deposit!)
  def withdraw = move(:withdraw!)

  def close
    PotsService.close!(pot: pot)
    redirect_to pots_path, notice: "Pot closed - its balance is back in your wallet."
  rescue PotsService::Error => e
    redirect_to pots_path, alert: e.message
  end

  private

  def pot = current_user.pots.where(mode: current_mode).find_by!(public_id: params[:id])

  # The form's idempotency key becomes the ledger reference suffix: a double submit
  # hits the unique reference and moves money once.
  def move(op)
    amount = parse_rupees(params[:amount]) or return redirect_to(pots_path, alert: "Enter a valid amount.")
    PotsService.public_send(op, pot:, amount_minor: amount, key: params[:idempotency_key].presence || SecureRandom.uuid)
    redirect_to pots_path, notice: op == :deposit! ? "Added #{Books.fmt(amount)}." : "Moved #{Books.fmt(amount)} to your wallet."
  rescue Ledger::DuplicateReference
    redirect_to pots_path, notice: "Already done (duplicate click ignored)."
  rescue PotsService::Error => e
    redirect_to pots_path, alert: e.message
  end
end
