# W3: instant-settlement throughput of the settler alone (no HTTP, no chain).
#   docker compose stop chain-relayer      # so it does not settle them first
#   docker compose exec -T -e N=1500 web sh -c 'cat > /tmp/s.rb && bin/rails runner /tmp/s.rb' < script/perf/settler_throughput.rb
#   docker compose start chain-relayer
# Creates N paid intents for the instant merchant (sandbox book), then settles them with
# batch size 1 (= the old one-transaction-per-payment loop) and with BATCH (micro-batches).
n = Integer(ENV.fetch("N", 1500))
m = Merchant.find_by(settlement_speed: "instant") or abort "no instant merchant"
payers = User.where("email_address LIKE 'bench%@bench.test'").order(:id).limit(n).to_a
abort "run bench/fixtures.rb first" if payers.size < n
abort "#{PaymentIntent.where(settlement_state: 'due').count} payments already due - stop chain-relayer first" if PaymentIntent.where(settlement_state: "due").count > 50

def make_due(m, payers)
  payers.each do |c|
    pi, _ = PaymentsService.create!(merchant: m, mode: "test", amount_minor: 100_00 + rand(900) * 100)   # whole rupees: no sandbox "magic" decline amounts
    PaymentsService.confirm!(intent: pi, customer: c)
  end
end

pending = m.pending_account("test")
results = {}
[1, InstantSettlementService::BATCH].each do |batch|
  make_due(m, payers.first(n / 2))
  BalanceCheckpoint.capture!([pending.id])
  t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  settled = InstantSettlementService.settle_due!(limit: n, batch:)
  s = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
  results["batch_#{batch}"] = { settled:, seconds: s.round(2), per_second: (settled / s).round(1), ms_each: (s * 1000 / settled).round(2) }
end
# the hot-balance read the settler does for every payment: full re-sum vs checkpoint + tail
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC); 20.times { pending.balance_from_all_postings }; full = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 50
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC); 20.times { pending.current_balance_minor }; cp = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 50
results[:hot_balance_read_ms] = { postings: Posting.where(account_id: pending.id).count, full_sum: full.round(2), checkpoint_plus_tail: cp.round(2) }
puts JSON.pretty_generate(results)
