# Settlement/anchor status for a list of payments: IDS=pi_a,pi_b bin/rails runner chain/scripts/status.rb
ids = ENV.fetch("IDS", "").split(",")
pis = PaymentIntent.where(public_id: ids).includes(chain_settlements: :chain_tx)
legs = pis.flat_map(&:chain_settlements)
fin = legs.filter_map(&:finality_ms).sort
out = { payments: pis.size, ledger_settled: pis.count { |p| p.settlement_state == "settled" },
        receipts: legs.map(&:status).tally, finality_ms: fin.empty? ? nil : { min: fin.first, p50: fin[fin.size / 2], max: fin.last },
        anchors_open: Chain::Anchor.where.not(status: "confirmed").count, txs_open: Chain::Tx.open.count,
        dup_refs: Chain::Settlement.group(:chain_id, :mode, :reference).having("count(*) > 1").count.size,
        dup_anchor_txs: Chain::Anchor.where.not(chain_tx_id: nil).group(:chain_tx_id).having("count(*) > 1").count.size,
        contract_records: (Chain::Contract.deployed("InstantSettlement").read(:recordCount) rescue "chain down"),
        db_receipts_confirmed: Chain::Settlement.where(chain_id: Chain.chain_id, status: "confirmed").count }
puts out.to_json
