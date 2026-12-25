class WalletsController < ApplicationController
  def show
    @wallet = current_user.wallet(current_mode)
    @postings = @wallet.postings.includes(:journal_entry).order(id: :desc).limit(12)
    @sent_today = current_user.sent_today_minor
    @pending = BankTransfer.where(user: current_user, mode: current_mode, status: "pending").order(id: :desc).limit(5)
    @people = current_user.recent_contacts
    @requests = PaymentRequest.open_for(current_user).where(mode: current_mode).includes(:requester).limit(3)
    @card = current_user.cards.where(mode: current_mode).where.not(status: "closed").first
    @credit = CreditLine.find_by(user: current_user, mode: current_mode)
  end
end
