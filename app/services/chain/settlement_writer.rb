# Writes queued settlement legs to the InstantSettlement contract as micro-batches
# (all legs waiting right now -> ONE transaction -> the next 1 s block).
# Idempotent end to end: the contract keys records by sha256(mode:reference) and
# treats an identical re-send as a no-op, so a re-broadcast can never double-record.
module Chain
  class SettlementWriter
    MAX_LEGS = 150

    def initialize(submitter:)
      @submitter = submitter
    end

    def contract = (@contract ||= Contract.deployed("InstantSettlement"))

    SOLO_PER_TICK = 20

    # W8: a reverted batch is NOT the end for its legs. One poisoned leg (e.g. a forged record
    # pre-written under the same ref by a stolen key -> ConflictingRecord) reverts the whole
    # batch; Submitter#finalize! re-queues such legs with chain_tx_id still pointing at the
    # reverted tx, and they are retried ONE PER TX here. Only a leg that reverts on its own is
    # marked failed (and reported by the verifier) - the innocent legs get their receipts.
    def submit_queued!
      retry_solo! + submit_batch!
    end

    def retry_solo!
      legs = Chain::Settlement.where(chain_id: @submitter.chain_id, status: "queued").where.not(chain_tx_id: nil)
                              .includes(:journal_entry).order(:id).limit(SOLO_PER_TICK).to_a
      legs.each { |leg| write([leg]) }
      legs.size
    end

    def submit_batch!
      legs = Chain::Settlement.where(chain_id: @submitter.chain_id, status: "queued", chain_tx_id: nil).includes(:journal_entry).order(:id).limit(MAX_LEGS).to_a
      return 0 if legs.empty?
      write(legs)
    end

    def write(legs)
      data = contract.call_data(:recordBatch, legs.map(&:leg))
      @submitter.submit!(kind: "settlement", to: contract.address, data:, gas: Submitter.settlement_gas(legs.size), items_count: legs.size) do |tx|
        Chain::Settlement.where(id: legs.map(&:id), status: "queued").update_all(status: "sent", chain_tx_id: tx.id, updated_at: Time.current)
      end
      legs.size
    end
  end
end
