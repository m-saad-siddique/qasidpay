# Anchors every sealed LedgerBlock in the LedgerAnchor contract.
#
#   enqueue_missing!  sealed blocks without a chain_anchors row -> queued   (catch-up after downtime)
#   reconcile!        compare with the contract's latestHeight: blocks already on-chain
#                     are confirmed (never sent twice); failed ones are re-queued
#   submit_queued!    one tx per block, in height order (the contract refuses gaps)
#   audit!            (W8) tamper detection on confirmed anchors: DB copy + contract vs ledger_blocks
module Chain
  class Anchorer
    def initialize(submitter:, rpc: Chain.rpc)
      @submitter, @rpc = submitter, rpc
    end

    def contract = (@contract ||= Contract.deployed("LedgerAnchor"))
    def chain_id = @submitter.chain_id

    def enqueue_missing!
      Chain::Anchor.connection.exec_insert(Chain::Anchor.sanitize_sql_array([<<~SQL, chain_id]))
        INSERT INTO chain_anchors (ledger_block_id, chain_id, mode, height, block_hash, status, sealed_at, created_at, updated_at)
        SELECT lb.id, ?, lb.mode, lb.height, lb.block_hash, 'queued', lb.sealed_at, now(), now()
          FROM ledger_blocks lb
         WHERE NOT EXISTS (SELECT 1 FROM chain_anchors ca WHERE ca.ledger_block_id = lb.id)
         ORDER BY lb.mode, lb.height
        ON CONFLICT DO NOTHING
      SQL
    end

    # Recovery: anything the chain already has is confirmed; failed anchors go back to the queue.
    # W8: the comparison uses the ledger block's hash AS IT IS NOW (not the copy queued in
    # chain_anchors), and both copies must agree - a rewritten ledger_blocks row stays failed.
    def reconcile!
      open = Chain::Anchor.where(chain_id:, status: %w[queued failed]).includes(:ledger_block).order(:mode, :height).to_a
      return 0 if open.empty?
      latest = Chain::MODES.to_h { |m, code| [m, contract.read(:latestHeight, code, rpc: @rpc)] }
      done = open.select { |a| a.height <= latest[a.mode] }
      checks = @rpc.batch_results(done.map { |a| contract.read_call(:isAnchored, Chain::MODES[a.mode], a.height, "0x#{a.ledger_block.block_hash}") })
      done.zip(checks).each do |a, hex|
        if contract.decode_output(:isAnchored, hex) && a.block_hash == a.ledger_block.block_hash
          a.update!(status: "confirmed", confirmed_at: a.confirmed_at || Time.current)
        else
          # The chain holds a DIFFERENT hash for this height: the DB block was rewritten
          # after anchoring (or the chain was). Never "fix" it - the verifier reports it.
          a.update!(status: "failed")
          Rails.logger.error("[chain] anchor mismatch #{a.mode}##{a.height}")
        end
      end
      # Re-queue only failures that are safe to send again (a reverted / dropped tx). An anchor whose
      # recorded hash no longer equals its ledger block is TAMPER evidence and stays failed: that
      # keeps its mode frozen. (W8 ci: an RPC node lagging behind answered latestHeight 0, the
      # tampered anchor fell out of `done`, was re-queued, and the freeze silently ended.)
      retry_ids = (open - done).select { |a| a.status == "failed" && a.ledger_block && a.block_hash == a.ledger_block.block_hash }.map(&:id)
      Chain::Anchor.where(id: retry_ids).update_all(status: "queued", chain_tx_id: nil, updated_at: Time.current)
      done.size
    end

    # W8: continuous tamper detection. reconcile! only looks at open anchors; a ledger block that
    # is rewritten AFTER its anchor was confirmed would otherwise only be seen by the verifier.
    #   1. DB side (all anchors, one join): the hash queued for anchoring must still equal the
    #      ledger block's hash;
    #   2. chain side (recent + a random window): the contract must hold the ledger block's hash.
    # A mismatch marks the anchor failed -> submit_queued! freezes that mode (loud, never "fixed").
    AUDIT_RECENT = 50
    AUDIT_RANDOM = 25

    def audit!
      flagged = []
      Chain::Anchor.joins(:ledger_block).where(chain_id:).where.not(status: "failed")
                   .where("chain_anchors.block_hash <> ledger_blocks.block_hash OR chain_anchors.height <> ledger_blocks.height OR chain_anchors.mode <> ledger_blocks.mode")
                   .find_each { |a| flagged << [a, "DB block hash differs from the hash queued for anchoring"] }
      confirmed = Chain::Anchor.where(chain_id:, status: "confirmed").includes(:ledger_block)
      sample = confirmed.order(id: :desc).limit(AUDIT_RECENT).to_a
      if (max = confirmed.maximum(:id).to_i) > AUDIT_RECENT
        sample += confirmed.where("chain_anchors.id >= ?", rand(1..max)).order(:id).limit(AUDIT_RANDOM).to_a
      end
      sample.uniq!(&:id)
      sample -= flagged.map(&:first)
      if sample.any?
        res = @rpc.batch_results(sample.map { |a| contract.read_call(:isAnchored, Chain::MODES[a.mode], a.height, "0x#{a.ledger_block.block_hash}") })
        sample.zip(res).each { |a, hex| flagged << [a, "on-chain anchor differs from the DB block"] unless contract.decode_output(:isAnchored, hex) }
      end
      flagged.each do |a, why|
        a.update!(status: "failed")
        Rails.logger.error("[chain] TAMPER? anchor #{a.mode}##{a.height}: #{why} - mode #{a.mode} frozen until ops investigate")
      end
      flagged.size
    end

    def frozen_modes = Chain::Anchor.where(chain_id:, status: "failed").distinct.pluck(:mode)

    def submit_queued!(limit: 200)
      # A mode with a hash MISMATCH is frozen: anchoring stops loudly instead of
      # building on a rewritten history (ops must investigate; the verifier reports it).
      frozen = frozen_modes
      queued = Chain::Anchor.where(chain_id:, status: "queued").where.not(mode: frozen)
                            .includes(:ledger_block).order(:mode, :height).limit(limit).to_a
      queued.each do |a|
        b = a.ledger_block
        data = contract.call_data(:anchor, Chain::MODES.fetch(a.mode), b.height, "0x#{b.block_hash}",
                                  b.prev_hash == LedgerBlock::GENESIS ? "0x#{'0' * 64}" : "0x#{b.prev_hash}",
                                  "0x#{b.merkle_root}", b.entries_count, b.sealed_at.to_i)
        @submitter.submit!(kind: "anchor", to: contract.address, data:, gas: Submitter::ANCHOR_GAS) do |tx|
          a.update!(status: "sent", chain_tx: tx)
        end
      end
      queued.size
    end
  end
end
