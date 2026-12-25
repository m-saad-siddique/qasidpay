class LedgerSealJob < ApplicationJob
  queue_as :ledger
  # W8 layers: chain + sign the finished audit records first, so the block commits to the newest
  # audit head. The ledger never waits for the vault: if signing fails, the block is sealed with
  # the previous head and the next run signs the backlog (the monitor alerts on an unsigned tail).
  def perform
    Account::MODES.each do |m|
      begin
        LedgerAudit.seal!(mode: m) if LayersSchema.ready?
      rescue StandardError => e
        Rails.logger.error("[ledger-audit] seal #{m} failed: #{e.class}: #{e.message[0, 200]}")
      end
      Ledger.seal!(mode: m)
    end
  end
end
