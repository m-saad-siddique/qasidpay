# W8 bots: canary ledger accounts - plausible-looking accounts ("Suspense - recovery",
# "Staff float") that NO code path ever posts to. A statement-level trigger on postings
# writes a canary_hits row for any posting to one (DB-level: raw SQL or a forged Ledger.post!
# from a compromised process trips it too). FinancialOpsJob "canary_sweep" turns new hits into
# OpsAlerts + AuditLog + a structured event; LedgerVerifier fails until ops acknowledge each hit.
class CanaryAccount < ApplicationRecord
  belongs_to :account
  SPECS = { "suspense:recovery" => "Suspense - recovery", "staff:float" => "Staff float", "fx:rounding_reserve" => "FX rounding reserve" }.freeze

  def self.plant!(modes: Account::MODES)
    modes.each do |mode|
      SPECS.each do |code, name|
        acct = Account.find_or_create_by_code!("#{code}:#{mode}", name:, kind: "equity", mode:, allow_negative: true)
        begin
          find_or_create_by!(account: acct) { |c| c.label = name }
        rescue ActiveRecord::RecordNotUnique
          find_by!(account: acct)   # a parallel plant won
        end
      end
    end
    count
  end

  # New hits -> alarm (once per hit). Returns how many were alerted.
  def self.sweep!
    CanaryHit.where(alerted_at: nil).includes(:account).order(:id).limit(500).to_a.each do |hit|
      OpsAlerts.raise!("canary_posting", key: "hit:#{hit.id}",
                       message: "posting #{hit.posting_id} (entry #{hit.journal_entry_id}) hit canary account #{hit.account.code}")
      AuditLog.record!("security.canary_posting", subject: hit.account.code, user: nil, posting_id: hit.posting_id, journal_entry_id: hit.journal_entry_id)
      StructuredEvents.emit("audit.canary_posting", canary_hit_id: hit.id, account_id: hit.account_id, journal_entry_id: hit.journal_entry_id)
      hit.update_columns(alerted_at: Time.current)
    end.size
  end
end
