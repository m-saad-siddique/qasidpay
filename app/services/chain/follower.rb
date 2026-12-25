# Follows the chain head and indexes new blocks into chain_blocks (explorer).
# One batched JSON-RPC round trip per poll, however many blocks arrived.
module Chain
  class Follower
    BACKFILL = 40     # blocks indexed on first start
    MAX_GAP = 300     # after a long outage, skip ahead (the chain keeps the full history anyway)

    attr_reader :head

    def initialize(rpc: Chain.rpc, chain_id: Chain.chain_id)
      @rpc, @chain_id = rpc, chain_id
      @last = nil
      @polls = 0
    end

    # Returns the newly indexed Chain::Block rows (oldest first).
    def poll!
      @head = @rpc.call("eth_blockNumber").to_i(16)
      @last ||= Chain::Block.where(chain_id: @chain_id).maximum(:number) || [@head - BACKFILL, -1].max
      @last = @head - MAX_GAP if @head - @last > MAX_GAP
      return [] if @head <= @last

      nums = ((@last + 1)..@head).to_a
      now = Time.current
      blocks = @rpc.batch_results(nums.map { |n| ["eth_getBlockByNumber", ["0x#{n.to_s(16)}", false]] }).compact
      rows = blocks.map do |b|
        { chain_id: @chain_id, number: b["number"].to_i(16), block_hash: b["hash"], parent_hash: b["parentHash"],
          proposer: b["miner"], tx_count: b["transactions"].size, gas_used: b["gasUsed"].to_i(16),
          minted_at: Time.zone.at(b["timestamp"].to_i(16)), observed_at: now }
      end
      Chain::Block.insert_all(rows, unique_by: [:chain_id, :number]) if rows.any?
      @last = @head
      prune! if ((@polls += 1) % 500).zero?
      Chain::Block.where(chain_id: @chain_id, number: nums).order(:number).to_a
    end

    def prune!
      cutoff = Chain::Block.where(chain_id: @chain_id).maximum(:number).to_i - Chain::Block::KEEP
      Chain::Block.where(chain_id: @chain_id).where(number: ...cutoff).delete_all if cutoff.positive?
    end
  end
end
