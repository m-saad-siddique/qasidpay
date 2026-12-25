# Read model for the ops console tiles (W3): counts over the whole ledger are cached
# for 15 s in Solid Cache. Verify / seal / reconcile always run live; this is only
# the overview.
module OpsStats
  TTL = 15.seconds
  module_function

  def fetch(mode)
    Rails.cache.fetch(["ops_stats/v1", mode], expires_in: TTL, race_condition_ttl: 3.seconds) do
      { trust: Account.find_by(code: "bank:trust:#{mode}")&.balance_minor.to_i,
        owed: Account.liabilities_minor(mode),
        fees: Account.find_by(code: "revenue:fees:#{mode}")&.current_balance_minor.to_i,
        entries_count: JournalEntry.where(mode:).count,
        pending_bank: BankTransfer.where(mode:, status: "pending").count }
    end
  end
end
