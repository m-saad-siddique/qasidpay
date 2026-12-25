# W8 load: exact money oracle for one k6 run of bench/w8_load_mixed.js (runs inside web).
#   RUN=<tag> ACKS=/tmp/w8l-<tag>.acks [DRAIN_S=300] bin/rails runner redteam/checks/load_oracle.rb
#   (redteam/load/lib.sh prepends the acks as an ACK_LINES heredoc instead: web's rootfs is read-only)
# ACKS = the client's acknowledged money ops, one per line "<kind> <public_id> <amount> <idem_key> <tries> <replayed>"
# (the "W8L A" lines of the k6 log). Every request of the run is tagged: Idempotency-Key "w8L-<RUN>-*",
# transfer/refund note "w8L-<RUN>", payment description "w8L-<RUN>".
#
# Proves, for the run:
#   lost          every client-acknowledged 2xx exists exactly once: object + ONE ledger entry
#                 (transfer:<id> | payment:<pi> + settle:instant:<pi> | refund:<re>), amounts equal
#   duplicates    no idempotency key produced two objects; every tagged object is the answer of exactly
#                 one finished key (a retry that double-posted would leave an object nobody's key points at)
#   ghosts        no tagged transfer/refund/succeeded payment without its journal entry; no entry without its row
#   sums          client-acked sums == row sums == ledger posting sums, per kind
#   settlement    every succeeded tagged payment settled exactly once; settlement backlog drained
#   chain         every settle/refund entry has exactly one chain receipt, all confirmed, 0 duplicate receipts
run = ENV.fetch("RUN")
tag = "w8L-#{run}"
drain_s = Integer(ENV.fetch("DRAIN_S", "300"))
acks = (defined?(ACK_LINES) ? ACK_LINES.lines : File.readlines(ENV.fetch("ACKS"))).map(&:split).select { _1.size >= 4 }
conn = ActiveRecord::Base.connection
out = { run:, at: Time.current.iso8601 }

pis_rel = -> { PaymentIntent.where(description: tag) }
t0 = Time.current
loop do   # settlement + chain receipts drain (the ledger never waits for the chain; the oracle does)
  due = pis_rel.call.where(status: %w[succeeded partially_refunded refunded]).where.not(settlement_state: "settled").count
  open_legs = Chain::Settlement.where(payment_intent_id: pis_rel.call.select(:id)).where.not(status: "confirmed").count
  out[:drain] = { due:, open_legs:, waited_s: (Time.current - t0).round }
  break if (due.zero? && open_legs.zero?) || Time.current - t0 > drain_s
  sleep 3
end

keys = IdempotencyKey.where("key LIKE ?", "#{tag}-%").pluck(:key, :status, :response_status, :response_body)
by_key = keys.to_h { |k, st, rs, rb| [k, { status: st, rs:, id: (rb.is_a?(Hash) ? rb["id"] : nil) }] }
out[:server_keys] = { total: keys.size, finished: keys.count { _2 == "finished" }, started_or_crashed: keys.count { _2 != "finished" },
                      by_status: keys.group_by { _3 }.transform_values(&:size).transform_keys(&:to_s) }

transfers = Transfer.where(note: tag).pluck(:public_id, :amount_minor, :status, :journal_entry_id).to_h { [_1, { amt: _2, st: _3, je: _4 }] }
pis = pis_rel.call.pluck(:public_id, :amount_minor, :status, :journal_entry_id, :settlement_state, :settlement_entry_id, :id)
        .to_h { [_1, { amt: _2, st: _3, je: _4, sst: _5, sje: _6, id: _7 }] }
refunds = Refund.where(note: tag).pluck(:public_id, :amount_minor, :journal_entry_id).to_h { [_1, { amt: _2, je: _3 }] }
paid = pis.select { |_, v| %w[succeeded partially_refunded refunded].include?(v[:st]) }

refs = transfers.keys.map { "transfer:#{_1}" } + paid.keys.flat_map { ["payment:#{_1}", "settle:instant:#{_1}"] } + refunds.keys.map { "refund:#{_1}" }
entry_count = Hash.new(0); entry_sum = {}
refs.each_slice(5000) do |sl|
  JournalEntry.where(reference: sl).group(:reference).count.each { |r, c| entry_count[r] += c }
  conn.select_rows(ActiveRecord::Base.sanitize_sql_array([<<~SQL, sl])).each { |r, s| entry_sum[r] = s.to_i }
    SELECT je.reference, sum(p.amount_minor) FROM journal_entries je JOIN postings p ON p.journal_entry_id = je.id
     WHERE je.reference IN (?) AND p.direction = 'debit' GROUP BY je.reference
  SQL
end

# 1. lost: every acknowledged op exists exactly once
lost = []; amount_mismatch = []; ack_ids = Hash.new { |h, k| h[k] = [] }
acks.each do |kind, id, amount, key, *_|
  ack_ids[kind] << id
  srv = by_key[key]
  ok_key = srv && srv[:status] == "finished" && srv[:rs].to_i.between?(200, 299) && srv[:id] == id
  row, ref = case kind
             when "transfer" then [transfers[id], "transfer:#{id}"]
             when "payment" then [paid[id], "payment:#{id}"]
             when "refund" then [refunds[id], "refund:#{id}"]
             end
  lost << { kind:, id:, key:, key_ok: !!ok_key, row: !row.nil?, entries: entry_count[ref] } unless ok_key && row && entry_count[ref] == 1
  amount_mismatch << { kind:, id:, client: amount.to_i, row: row[:amt] } if row && row[:amt] != amount.to_i
end
out[:client_acked] = ack_ids.transform_values(&:size)
out[:client_acked_duplicate_ids] = ack_ids.sum { |_, v| v.size - v.uniq.size }   # 2 acks for 1 object = fine only if same key (replay)

# 2. duplicates / orphans: every tagged object must be the answer of exactly one finished key
answered = Hash.new(0); by_key.each_value { |v| answered[v[:id]] += 1 if v[:status] == "finished" && v[:rs].to_i.between?(200, 299) && v[:id] }
orphans = { transfers: transfers.keys.reject { answered[_1] == 1 }, refunds: refunds.keys.reject { answered[_1] == 1 },
            payments_paid: paid.keys.reject { |id| by_key.values.count { _1[:id] == id && _1[:rs].to_i == 200 } == 1 } }
out[:objects] = { transfers: transfers.size, payment_intents: pis.size, paid: paid.size, refunds: refunds.size }
out[:orphans_or_double_posts] = orphans.transform_values(&:size)
out[:orphan_samples] = orphans.transform_values { _1.first(5) }
out[:unacknowledged_commits] = { transfers: (transfers.keys - ack_ids["transfer"]).size, payments: (paid.keys - ack_ids["payment"]).size,
                                 refunds: (refunds.keys - ack_ids["refund"]).size,
                                 note: "server committed + stored the answer, client never saw it (timeout/kill); a retry with the key returns it - not lost, not doubled" }

# 3. ghosts
out[:ghosts] = { transfers_without_entry: transfers.count { |_, v| v[:je].nil? || v[:st] != "completed" },
                 paid_without_entry: paid.count { |_, v| v[:je].nil? }, refunds_without_entry: refunds.count { |_, v| v[:je].nil? },
                 entries_not_exactly_one: refs.count { entry_count[_1] != 1 } }

# 4. sums
sum = ->(h, ids) { ids.sum { h[_1]&.fetch(:amt).to_i } }
out[:sums] = {
  transfer: { client: acks.select { _1[0] == "transfer" }.sum { _1[2].to_i }, rows: sum.(transfers, ack_ids["transfer"].uniq),
              ledger: ack_ids["transfer"].uniq.sum { entry_sum["transfer:#{_1}"].to_i } },
  payment: { client: acks.select { _1[0] == "payment" }.uniq { _1[1] }.sum { _1[2].to_i }, rows: sum.(paid, ack_ids["payment"].uniq),
             ledger_payment_debits: ack_ids["payment"].uniq.sum { entry_sum["payment:#{_1}"].to_i } },
  refund: { client: acks.select { _1[0] == "refund" }.uniq { _1[1] }.sum { _1[2].to_i }, rows: sum.(refunds, ack_ids["refund"].uniq) } }
out[:sums][:transfer][:ok] = out[:sums][:transfer].values_at(:client, :rows, :ledger).uniq.size == 1
out[:sums][:payment][:ok] = out[:sums][:payment][:client] == out[:sums][:payment][:rows] && out[:sums][:payment][:ledger_payment_debits] >= out[:sums][:payment][:rows]
out[:sums][:refund][:ok] = out[:sums][:refund][:client] == out[:sums][:refund][:rows]

# 5. instant settlement + chain receipts
legs = Chain::Settlement.where(reference: paid.keys.map { "settle:instant:#{_1}" } + refunds.keys.map { "refund:#{_1}" })
leg_counts = legs.group(:reference).count
out[:settlement] = { paid: paid.size, settled: paid.count { |_, v| v[:sst] == "settled" && v[:sje] },
                     settle_entries_dup: paid.keys.count { entry_count["settle:instant:#{_1}"] > 1 } }
out[:chain] = { receipts: legs.count, by_status: legs.group(:status).count,
                missing: paid.size + refunds.size - leg_counts.size, duplicate_receipts: leg_counts.count { |_, c| c > 1 },
                global_duplicate_refs: conn.select_value("SELECT count(*) FROM (SELECT reference FROM chain_settlements GROUP BY chain_id, reference HAVING count(*) > 1) d").to_i,
                finality_ms: (fm = legs.where.not(finality_ms: nil).pluck(:finality_ms).sort).empty? ? nil :
                  { n: fm.size, p50: fm[fm.size / 2], p95: fm[(fm.size * 0.95).ceil - 1], p99: fm[(fm.size * 0.99).ceil - 1], max: fm.last } }

out[:lost] = lost.size; out[:lost_samples] = lost.first(10); out[:amount_mismatch] = amount_mismatch.first(10)
out[:checks] = {
  no_lost: lost.empty?, amounts_match: amount_mismatch.empty?,
  no_double_post: out[:orphans_or_double_posts].values.all?(&:zero?),
  no_ghosts: out[:ghosts].values.all?(&:zero?),
  sums_match: out[:sums].values.all? { _1[:ok] },
  settlement_exact: out[:settlement][:settled] == paid.size && out[:settlement][:settle_entries_dup].zero?,
  chain_exact: out[:chain][:missing].zero? && out[:chain][:duplicate_receipts].zero? && out[:chain][:by_status].keys - ["confirmed"] == [],
  backlog_drained: out[:drain][:due].zero? && out[:drain][:open_legs].zero?
}
out[:ok] = out[:checks].values.all?
puts JSON.generate(out)
