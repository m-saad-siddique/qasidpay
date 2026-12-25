# W5: wallet activity feed, grouped by day, filter in/out, keyset pagination (?before=<posting id>).
class ActivitiesController < ApplicationController
  PER_PAGE = 30

  def show
    @wallet = current_user.wallet(current_mode)
    scope = @wallet.postings.includes(:journal_entry).order(id: :desc)
    @filter = params[:filter].presence_in(%w[in out]) || "all"
    scope = scope.where(direction: @filter == "in" ? "credit" : "debit") unless @filter == "all"
    scope = scope.where(id: ...params[:before].to_i) if params[:before].to_i.positive?
    rows = scope.limit(PER_PAGE + 1).to_a
    @more = rows.size > PER_PAGE
    @postings = rows.first(PER_PAGE)
  end
end
