# One settlement leg (instant settlement, refund claw-back, daily batch) -> its
# receipt in the InstantSettlement contract.
module Chain
  class Settlement < ApplicationRecord
    self.table_name = "chain_settlements"
    belongs_to :merchant
    belongs_to :payment_intent, optional: true
    belongs_to :journal_entry
    belongs_to :chain_tx, class_name: "Chain::Tx", optional: true

    def leg
      { "ref" => "0x#{ref_hash}", "merchant" => "0x#{merchant_hash}", "amountMinor" => amount_minor,
        "mode" => Chain::MODES.fetch(mode), "kind" => Chain::KINDS.fetch(kind),
        "entryHash" => "0x#{journal_entry.entry_hash}", "ledgerTime" => (ledger_at.to_r * 1000).to_i }
    end
  end
end
