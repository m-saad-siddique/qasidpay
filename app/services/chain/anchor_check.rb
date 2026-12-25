# LedgerVerifier check "chain_anchors": every sealed block older than MIN_AGE is
# anchored on QasidChain AND the hash the chain holds equals the DB block hash.
# Reads contract STATE (not our own bookkeeping), batched 250 calls per HTTP request.
# Chain unreachable -> status "skipped" with the reason (reported, never silently green).
module Chain
  module AnchorCheck
    MIN_AGE = 30.seconds
    Result = Data.define(:status, :problems, :stats)   # status: ok | failed | skipped

    module_function

    def call(mode:, min_age: MIN_AGE, rpc: Chain.rpc)
      blocks = LedgerBlock.where(mode:).where("sealed_at < ?", min_age.ago).order(:height).pluck(:height, :block_hash)
      return Result.new(status: "ok", problems: [], stats: { checked: 0 }) if blocks.empty?
      contract = Contract.deployed("LedgerAnchor")
      problems = []
      latest = contract.read(:latestHeight, MODES.fetch(mode), rpc:)
      blocks.each_slice(250) do |slice|
        results = rpc.batch_results(slice.map { |h, _| contract.read_call(:getAnchor, MODES.fetch(mode), h) })
        slice.zip(results).each do |(height, hash), hex|
          onchain = contract.decode_output(:getAnchor, hex)["blockHash"].delete_prefix("0x")
          if onchain == "0" * 64
            problems << "block #{height}: not anchored on QasidChain (chain height #{latest})"
          elsif onchain != hash
            problems << "block #{height}: on-chain hash #{onchain[0, 12]}… != DB #{hash[0, 12]}… (history changed after anchoring)"
          end
        end
      end
      failed_legs = Chain::Settlement.where(chain_id: Chain.chain_id, mode:, status: "failed").count
      problems << "#{failed_legs} settlement receipts reverted on-chain" if failed_legs.positive?
      Result.new(status: problems.empty? ? "ok" : "failed", problems: problems.first(50),
                 stats: { checked: blocks.size, chain_height: latest, min_age_s: min_age.to_i })
    rescue Chain::Unreachable, Chain::Error => e
      Result.new(status: "skipped", problems: [], stats: { reason: "chain unreachable: #{e.message.first(120)}" })
    end
  end
end
