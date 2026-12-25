# A signed transaction from the operator account. The raw bytes are stored
# BEFORE sending, so after any crash the exact same tx (same nonce, same hash)
# can be re-broadcast - a retry can never become a second, different write.
module Chain
  class Tx < ApplicationRecord
    self.table_name = "chain_txs"
    has_many :anchors, class_name: "Chain::Anchor", foreign_key: :chain_tx_id
    has_many :settlements, class_name: "Chain::Settlement", foreign_key: :chain_tx_id

    scope :open, -> { where(status: %w[signed sent]) }
    def final? = %w[confirmed reverted].include?(status)
  end
end
