# Pushes explorer updates to the ops page over Turbo Streams (Solid Cable: the
# relayer writes the message into Postgres, the web's cable server delivers it).
# Stats/validators/chart are re-sent at most once a second and only when changed.
module Chain
  module Broadcaster
    STREAM = "qasidchain"

    module_function

    def publish(blocks: [], txs: [], stats: false)
      return if Rails.env.test?
      nodes = Array(Rails.cache.read(Health::CACHE_KEY)&.dig("nodes"))
      blocks.last(14).each do |b|
        Turbo::StreamsChannel.broadcast_prepend_to(STREAM, target: "chain-blocks", partial: "chain/block", locals: { block: b, nodes: })
      end
      txs.each do |t|
        Turbo::StreamsChannel.broadcast_remove_to(STREAM, target: "ctx-#{t.id}")
        Turbo::StreamsChannel.broadcast_prepend_to(STREAM, target: "chain-txs", partial: "chain/tx_row", locals: { tx: t })
      end
      new_txs = Chain::Tx.where(chain_id: Chain.chain_id, status: "sent").where("id > ?", @last_tx_id.to_i).where.not(kind: "test").order(:id).last(15)
      new_txs.each { |t| Turbo::StreamsChannel.broadcast_prepend_to(STREAM, target: "chain-txs", partial: "chain/tx_row", locals: { tx: t }) }
      @last_tx_id = [@last_tx_id.to_i, *new_txs.map(&:id), *txs.map(&:id)].max
      publish_stats if stats || blocks.any?
    rescue StandardError => e
      Rails.logger.warn("[chain] broadcast failed: #{e.class}: #{e.message.first(160)}")   # never break the relayer for UI
    end

    def publish_stats
      stats = Stats.current
      health = Rails.cache.read(Health::CACHE_KEY)
      digest = Digest::SHA256.hexdigest(Marshal.dump([stats.except(:head_at), health&.except("checked_at")]))
      return if digest == @last_digest
      @last_digest = digest
      Turbo::StreamsChannel.broadcast_replace_to(STREAM, target: "chain-stats", partial: "chain/stats", locals: { stats:, health: })
      Turbo::StreamsChannel.broadcast_replace_to(STREAM, target: "chain-headline", partial: "chain/headline", locals: { stats:, health: })
      Turbo::StreamsChannel.broadcast_replace_to(STREAM, target: "chain-validators", partial: "chain/validators", locals: { health: })
      Turbo::StreamsChannel.broadcast_replace_to(STREAM, target: "chain-finality", partial: "chain/finality", locals: { stats: })
    end
  end
end
