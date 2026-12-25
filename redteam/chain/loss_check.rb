# Zero-loss / zero-duplicate check for a load window (inside web): SINCE=<iso8601>
# Every payment to the instant merchant that succeeded in the window must have exactly ONE
# settlement entry and exactly ONE confirmed on-chain receipt.
since = Time.zone.parse(ENV.fetch("SINCE"))
m = Merchant.find_by!(name: "Chai Corner")
pis = PaymentIntent.where(merchant: m, status: "succeeded").where("succeeded_at >= ?", since)
ids = pis.pluck(:id)
legs = Chain::Settlement.where(payment_intent_id: ids, kind: "instant")
per_pi = legs.group(:payment_intent_id).count
out = { since: since.iso8601, payments_succeeded: ids.size, settled_in_ledger: pis.where(settlement_state: "settled").count,
        legs: legs.group(:status).count, payments_without_leg: ids.size - per_pi.size, payments_with_2plus_legs: per_pi.count { |_, c| c > 1 },
        settle_entries_dup: JournalEntry.where(reference: pis.pluck(:public_id).map { |p| "settle:instant:#{p}" }).group(:reference).having("count(*) > 1").count.size,
        open_txs: Chain::Tx.open.count }
out[:ok] = out[:payments_without_leg].zero? && out[:payments_with_2plus_legs].zero? && out[:settle_entries_dup].zero? &&
           out[:legs].keys == ["confirmed"] && out[:settled_in_ledger] == ids.size
puts out.to_json
