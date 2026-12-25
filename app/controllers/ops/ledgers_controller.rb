module Ops
  class LedgersController < BaseController
    def show
      @entries = JournalEntry.where(mode: current_mode).includes(postings: :account).order(id: :desc).limit(25)
      @accounts = Account.where(mode: current_mode, user_id: nil).order(:code).to_a
      @balances = Account.display_balances(@accounts)   # hot accounts: one batched query, not one each
    end
  end
end
