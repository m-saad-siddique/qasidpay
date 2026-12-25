# W8 layers: per-book kill switch for money LEAVING the platform (docs/upgrade/W8-parts/layers-controls.md).
#
#   engaged by   LedgerMonitor when an invariant breaks (unbalanced entry, negative balance,
#                safeguarding shortfall, checkpoint drift, duplicate reference, audit-chain break,
#                unacknowledged canary hit)
#   checked by   every money-out path: BankingService.start_payout! (withdrawals, Raast sends,
#                merchant payouts, settlement batches + re-runs, instant merchants' settled
#                balance sweep), BankPayoutJob (nothing queued before the freeze reaches the bank),
#                CardNetworkSettlement (paying the card scheme)
#   cleared by   TWO different ops users only: MakerChecker "freeze_clear" (request by one,
#                approve by another). A deferred DB trigger refuses any clear without that
#                executed approval, so not even raw SQL from the app role can lift it.
# Money IN (top-ups, payments, refunds into wallets) is never blocked.
class MoneyOutFreeze < ApplicationRecord
  class Frozen < BankingService::Error; end

  belongs_to :clear_approval, class_name: "OpsApproval", optional: true
  belongs_to :cleared_by, class_name: "User", optional: true
  scope :active, -> { where(status: "active") }

  MESSAGE = "Money out is paused for a safety check by our operations team. Your balance is safe; please try again later."

  # uncached: jobs/tests run with the query cache on, and this decides whether money leaves
  def self.active?(mode) = uncached { active.where(mode:).exists? }
  def self.current(mode) = uncached { active.find_by(mode:) }

  def self.check!(mode)
    raise Frozen, MESSAGE if active?(mode)
  end

  # Engage (or add a violation to the active freeze). Race-safe: the partial unique index
  # allows one active freeze per book; a parallel engage just appends.
  def self.engage!(mode:, check:, reason:, details: {})
    item = { "check" => check.to_s, "reason" => reason.to_s[0, 300], "details" => details, "at" => Time.current.utc.iso8601(3) }
    now = Time.current
    created = transaction(requires_new: true) do
      create!(mode:, reason: "#{check}: #{reason}"[0, 500], checks: [item], engaged_at: now)
    end
    AuditLog.record!("ledger.money_out_frozen", subject: "freeze:#{created.id}", user: nil, mode:, check: check.to_s, reason: reason.to_s[0, 300])
    StructuredEvents.emit("ledger.money_out_frozen", freeze_id: created.id, mode:, check: check.to_s)
    created
  rescue ActiveRecord::RecordNotUnique
    f = current(mode) or retry
    connection.exec_update(sanitize_sql_array([<<~SQL, [item].to_json, now, f.id]), "MoneyOutFreeze append")
      UPDATE money_out_freezes SET checks = (checks || ?::jsonb), violations_count = violations_count + 1, updated_at = ? WHERE id = ? AND status = 'active'
    SQL
    f
  end

  # Only from MakerChecker.execute! ("freeze_clear", approved by a second ops user).
  def self.clear!(id, approval:, by:)
    f = lock.find(id)
    raise ArgumentError, "freeze #{id} is already cleared" unless f.status == "active"
    f.update!(status: "cleared", clear_approval_id: approval.id, cleared_by: by, cleared_at: Time.current)
    AuditLog.record!("ledger.money_out_unfrozen", subject: "freeze:#{f.id}", user: by, mode: f.mode, approval: approval.public_id,
                     requested_by: approval.requested_by_id)
    StructuredEvents.emit("ledger.money_out_unfrozen", freeze_id: f.id, mode: f.mode, approval_id: approval.id)
    { "freeze_id" => f.id, "mode" => f.mode, "cleared" => true }
  end
end
