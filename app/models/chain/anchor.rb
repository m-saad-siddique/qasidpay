# One sealed LedgerBlock -> its on-chain anchor in LedgerAnchor.
module Chain
  class Anchor < ApplicationRecord
    self.table_name = "chain_anchors"
    belongs_to :ledger_block
    belongs_to :chain_tx, class_name: "Chain::Tx", optional: true
  end
end
