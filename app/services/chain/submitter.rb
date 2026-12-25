# The single writer for the operator account.
#
# Nonce discipline (the classic way relayers lose money or stall):
#   * one process holds the relayer leader lock, and every nonce allocation also
#     takes a transaction-scoped advisory lock -> two writers can never sign the
#     same nonce (and the UNIQUE (chain, from, nonce) index refuses it anyway);
#   * the signed raw tx is stored BEFORE it is sent -> after a crash or a chain
#     outage the SAME bytes are re-broadcast (same hash), never a new tx;
#   * receipts decide the outcome; a revert is recorded, never silently retried.
module Chain
  class Submitter
    ANCHOR_GAS = 300_000
    DEPLOY_GAS = 4_000_000
    RESEND_AFTER = 4.0   # seconds without a receipt before re-broadcasting

    def self.settlement_gas(legs) = 150_000 + 140_000 * legs

    attr_reader :key, :chain_id, :rpc

    def initialize(rpc: Chain.rpc, key: Chain.signer, chain_id: Chain.chain_id)
      @rpc, @key, @chain_id = rpc, key, chain_id
      @nonce = nil
    end

    # Sign + persist + broadcast. The block runs inside the DB transaction that
    # inserts the Chain::Tx, so linking anchors/settlements to it is atomic.
    def submit!(kind:, to:, data:, gas:, items_count: 1)
      tx = Chain::Tx.transaction(requires_new: true) do
        Chain::Tx.connection.execute("SELECT pg_advisory_xact_lock(hashtext('qasidchain-nonce'))::text")
        nonce = (@nonce ||= sync_nonce)
        signed = Transaction.sign(key:, chain_id:, nonce:, to:, data:, gas:)
        t = Chain::Tx.create!(chain_id:, kind:, status: "signed", from_address: key.address, to_address: to,
                              nonce:, tx_hash: signed.hash, raw_tx: signed.raw, items_count:)
        yield t if block_given?
        t
      end
      @nonce = tx.nonce + 1
      broadcast!(tx)
      tx
    rescue ActiveRecord::RecordNotUnique
      @nonce = nil   # someone else used this nonce: resync from DB + chain next time
      raise
    end

    def sync_nonce
      db = Chain::Tx.where(chain_id:, from_address: key.address).maximum(:nonce)
      onchain = rpc.call("eth_getTransactionCount", key.address, "pending").to_i(16)
      [db ? db + 1 : 0, onchain].max
    end

    def reset_nonce! = (@nonce = nil)

    def broadcast!(tx)
      rpc.call("eth_sendRawTransaction", tx.raw_tx)
      mark_sent(tx)
    rescue RpcError => e
      if e.message.match?(/known|already|nonce too low/i)
        @nonce = nil if e.message.match?(/nonce too low/i)   # W8: maybe a foreign tx took it - resync next time
        mark_sent(tx)   # the node has it (or it is mined): the receipt decides (see reclaim_foreign_nonces!)
      else
        tx.update_columns(revert_reason: e.message.to_s.first(250), send_attempts: tx.send_attempts + 1, updated_at: Time.current)
        @nonce = nil if e.message.match?(/nonce/i)
        Rails.logger.warn("[chain] send #{tx.tx_hash} failed: #{e.message}")
      end
    rescue Unreachable
      nil   # stays "signed"; resend_stale! picks it up when the chain is back
    end

    # Re-broadcast exact signed bytes of txs that have no receipt yet, in nonce order.
    def resend_stale!
      stale = Chain::Tx.open.where(chain_id:, from_address: key.address)
                       .where("status = 'signed' OR sent_at < ?", RESEND_AFTER.seconds.ago).order(:nonce).limit(500).to_a
      return 0 if stale.empty?
      rpc.batch(stale.map { |t| ["eth_sendRawTransaction", [t.raw_tx]] }).zip(stale).each do |res, t|
        err = res["error"]&.dig("message").to_s
        if err.empty? || err.match?(/known|already|nonce too low/i)
          mark_sent(t)
        else
          t.update_columns(revert_reason: err.first(250), updated_at: Time.current)
        end
      end
      stale.size
    end

    # Ask for receipts of every open tx in ONE batched call; finalize those mined.
    def confirm_open!
      open = Chain::Tx.open.where(chain_id:, status: "sent").order(:nonce).limit(1000).to_a
      return [] if open.empty?
      receipts = rpc.batch(open.map { |t| ["eth_getTransactionReceipt", [t.tx_hash]] })
      done = open.zip(receipts).filter_map { |t, r| finalize!(t, r["result"]) if r["result"] }
      reclaim_foreign_nonces!(open.zip(receipts).reject { |_, r| r["result"] }.map(&:first))
      done
    end

    # W8: the nonce discipline only holds while EVERY signature comes from this submitter. If the
    # key is used elsewhere (operator running a manual script, or a stolen key), a foreign tx
    # takes one of our nonces: our signed tx can then never be mined ("nonce too low" forever)
    # and before this fix it sat in "sent" for ever, silently stalling its anchors/receipts.
    # Now: once the chain's mined nonce has passed ours, the grace period is over and there is
    # still no receipt for OUR hash, the tx is closed as reverted (reason says why, loudly) and its
    # work is re-queued for a fresh nonce. Safe because every write is idempotent on-chain.
    class_attribute :foreign_nonce_grace, default: 30.seconds

    def reclaim_foreign_nonces!(pending)
      stale = pending.select { |t| t.from_address == key.address && t.sent_at && t.sent_at < foreign_nonce_grace.ago }
      return 0 if stale.empty?
      mined = rpc.call("eth_getTransactionCount", key.address, "latest").to_i(16)
      stale.select { |t| t.nonce < mined }.count do |t|
        next false if rpc.call("eth_getTransactionReceipt", t.tx_hash)   # a lagging node a moment ago
        abandon!(t, "nonce #{t.nonce} consumed by a tx this relayer did not sign (signer key used elsewhere?)")
      end
    end

    def abandon!(tx, reason, at: Time.current)
      Chain::Tx.transaction(requires_new: true) do
        tx.lock!
        return false if tx.final?
        tx.update!(status: "reverted", revert_reason: reason.first(250), confirmed_at: at)
        tx.anchors.update_all(status: "queued", chain_tx_id: nil, updated_at: at)
        Chain::Settlement.where(chain_tx_id: tx.id).update_all(status: "queued", chain_tx_id: nil, updated_at: at)
      end
      @nonce = nil
      Rails.logger.error("[chain] SECURITY tx #{tx.tx_hash} (#{tx.kind}) abandoned: #{reason}; its work is re-queued")
      true
    end

    def finalize!(tx, receipt, at: Time.current)
      ok = receipt["status"] == "0x1"
      reason = ok ? nil : revert_reason(tx, receipt)
      Chain::Tx.transaction(requires_new: true) do
        tx.lock!
        return nil if tx.final?
        tx.update!(status: ok ? "confirmed" : "reverted", block_number: receipt["blockNumber"].to_i(16),
                   block_hash: receipt["blockHash"], gas_used: receipt["gasUsed"].to_i(16), confirmed_at: at, revert_reason: reason)
        if ok
          tx.anchors.find_each { |a| a.update!(status: "confirmed", confirmed_at: at, lag_ms: ((at - a.sealed_at) * 1000).round) }
          Chain::Settlement.where(chain_tx_id: tx.id).update_all(
            ["status = 'confirmed', confirmed_at = ?, finality_ms = GREATEST(0, (EXTRACT(EPOCH FROM (?::timestamptz - COALESCE(origin_at, ledger_at))) * 1000)::int), updated_at = ?", at, at, at])
        else
          Rails.logger.error("[chain] tx #{tx.tx_hash} (#{tx.kind}) reverted: #{reason}")
          tx.anchors.update_all(status: "failed", updated_at: at)
          legs = Chain::Settlement.where(chain_tx_id: tx.id)
          # W8: a multi-leg batch reverts as a whole when ONE leg is bad: re-queue its legs for a
          # one-by-one retry (SettlementWriter#retry_solo!); a single leg that reverts is failed.
          if tx.kind == "settlement" && tx.items_count > 1
            legs.update_all(status: "queued", updated_at: at)
          else
            legs.update_all(status: "failed", updated_at: at)
          end
        end
      end
      tx
    end

    private

    def mark_sent(tx)
      tx.update_columns(status: "sent", sent_at: Time.current, send_attempts: tx.send_attempts + 1, updated_at: Time.current) if tx.status == "signed" || tx.status == "sent"
    end

    def revert_reason(tx, receipt)
      raw = receipt["revertReason"]
      return "reverted (out of gas?)" if raw.blank?
      contract = Contract::NAMES.map { |n| Contract.new(n) }.lazy.filter_map { |c| c.decode_error(raw) }.first
      contract || raw.to_s.first(250)
    end
  end
end
