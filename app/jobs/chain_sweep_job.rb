# Safety net next to the relayer (which normally does this within milliseconds):
# settles any instant-settlement payment still "due" and queues anchors for
# sealed ledger blocks. Pure DB work - it never needs the chain to be up.
class ChainSweepJob < ApplicationJob
  queue_as :ledger
  limits_concurrency to: 1, key: "chain-sweep", duration: 2.minutes

  def perform
    InstantSettlementService.sweep!(limit: 2_000)   # W6: grace window + skip busy merchants, never waits on the relayer
    Chain::Anchorer.new(submitter: Struct.new(:chain_id).new(Chain.chain_id)).enqueue_missing!
  end
end
