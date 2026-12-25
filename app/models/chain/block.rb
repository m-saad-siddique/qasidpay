# Explorer index of QasidChain blocks (written by the relayer's follower, pruned).
module Chain
  class Block < ApplicationRecord
    self.table_name = "chain_blocks"
    KEEP = 20_000
    def txs = Chain::Tx.where(chain_id:, block_number: number)
  end
end
