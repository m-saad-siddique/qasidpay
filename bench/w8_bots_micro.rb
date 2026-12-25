# W8 bots: in-process cost of the synchronous bot defences on the transfer path (no HTTP noise).
#   docker compose exec -T web sh -c 'cat > /tmp/m.rb && bin/rails runner /tmp/m.rb' < bench/w8_bots_micro.rb
# Measures (sandbox book, real tables): BehaviourRisk.score (1 SQL + FlowStat + wallet), the
# honeytoken payee check, RequestSignature.verify (HMAC + Redis SET NX), a PoW verify, and the
# canary trigger on Ledger.post! (posting to normal accounts) vs a baseline post.
n = Integer(ENV.fetch("N", 400))
users = User.where("email_address LIKE 'bench%@bench.test'").order(:id).limit(50).to_a
abort "run bench/fixtures.rb first" if users.size < 10
s = users[0].sessions.create!(ip_address: "bench", user_agent: "bench", last_seen_at: Time.current)
ctx = BehaviourRisk.context(channel: "api", session: s, mode: "test")
ms = ->(&blk) { t = Process.clock_gettime(Process::CLOCK_MONOTONIC); n.times { |i| blk.call(i) }; ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000.0 / n).round(3) }
ActiveRecord::Base.uncached do
  out = {}
  out[:behaviour_score_ms] = ms.() { |i| BehaviourRisk.score(sender: users[i % 50], recipient: users[(i + 1) % 50], amount_minor: 500_00, context: ctx) }
  # the pre-W8-perf version of the score's reads (one 5-subquery SQL + FlowStat + wallet, always),
  # to compare with behaviour_score_ms (known payee, small amount = 1 query) on the same host load
  legacy = lambda do |a, b|
    sql = ActiveRecord::Base.sanitize_sql_array([<<~SQL, s: a.id, r: b.id, m10: 10.minutes.ago, h1: 1.hour.ago])
      SELECT (SELECT MIN(created_at) FROM transfers WHERE sender_id = :s AND recipient_id = :r AND status = 'completed') AS first_paid,
             (SELECT COUNT(*) FROM transfers WHERE sender_id = :s AND created_at > :m10) AS recent_10m,
             (SELECT COALESCE(SUM(amount_minor), 0) FROM transfers WHERE sender_id = :s AND status = 'completed' AND created_at > :h1) AS sent_1h,
             (SELECT COUNT(DISTINCT t.recipient_id) FROM transfers t
               WHERE t.sender_id = :s AND t.status = 'completed' AND t.created_at > :h1 AND t.recipient_id <> :r
                 AND NOT EXISTS (SELECT 1 FROM transfers p WHERE p.sender_id = :s AND p.recipient_id = t.recipient_id
                                                         AND p.status = 'completed' AND p.created_at <= :h1)) AS new_payees_1h,
             (SELECT COUNT(DISTINCT sender_id) FROM transfers WHERE recipient_id = :r AND status = 'completed' AND created_at > :h1) AS payee_senders
    SQL
    ActiveRecord::Base.connection.select_one(sql)
    FlowStat.find_by(subject_type: "user", subject_id: a.id, metric: "amount")
    a.wallet("test").balance_minor
  end
  out[:behaviour_reads_legacy_ms] = ms.() { |i| legacy.(users[i % 50], users[(i + 1) % 50]) }
  out[:behaviour_score_queries] = begin
    q = 0
    sub = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, pl| q += 1 unless pl[:name].in?(%w[SCHEMA TRANSACTION]) || pl[:cached] }
    BehaviourRisk.score(sender: users[0], recipient: users[1], amount_minor: 500_00, context: ctx)
    ActiveSupport::Notifications.unsubscribe(sub)
    q
  end
  out[:honey_payee_check_ms] = ms.() { |i| Honeytoken.payee_user_ids.include?(users[i % 50].id) }
  key = ApiKey.where(mode: "test").where.not(signing_secret: nil).first || ApiKey.where(mode: "test").first.tap { _1.enable_signing! }
  secret = key.signing_secret
  req = ->(i) { ActionDispatch::Request.new(Rack::MockRequest.env_for("/api/v1/payment_intents?limit=1", "REQUEST_METHOD" => "GET",
                  "HTTP_QASIDPAY_SIGNATURE" => RequestSignature.header_for(secret, method: "GET", path: "/api/v1/payment_intents", query: "limit=1"))) }
  reqs = Array.new(n) { req.(_1) }
  out[:signature_verify_ms] = ms.() { |i| RequestSignature.verify(reqs[i], key).ok || raise("sig failed") }
  out[:signature_store] = ENV["REDIS_URL"].present? ? "redis" : "db"
  chs = Array.new(n) { ch = ProofOfWork.issue(scope: "bench", bits: 8); [ch, ProofOfWork.solve(ch, 8)] }
  out[:pow_verify_ms] = ms.() { |i| ProofOfWork.verify(*chs[i], scope: "bench", min_bits: 8).ok || raise("pow") }
  trust = Account.system!("bank:trust", "test")
  w = users[1].wallet("test")
  out[:ledger_post_with_canary_trigger_ms] = ms.() { |i| Ledger.post!(kind: "topup", mode: "test", reference: "w8-micro:#{SecureRandom.hex(8)}", lines: [Ledger.debit(trust, 1), Ledger.credit(w, 1)]) }
  # A/B on the real hot path: TransfersService.send_money! (lock, risk, Ledger.post!, Transfer row)
  # with the W8 defences ON (BehaviourRisk context + honeytoken check) vs OFF, interleaved so both
  # arms see the same host load. Known payees (i -> i+1), tiny amounts: nobody is stepped up.
  ab = { on: [], off: [] }
  m = [n / 2, 200].min
  users.first(20).each { |u| Ledger.post!(kind: "topup", mode: "test", reference: "w8-micro-fund:#{SecureRandom.hex(8)}", lines: [Ledger.debit(trust, 100_000), Ledger.credit(u.wallet("test"), 100_000)]) }
  (m * 2).times do |i|
    arm = i.even? ? :on : :off
    a, b = users[i % 20], users[(i + 1) % 20]
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    BotGuard.with_enforcement(arm == :on) do
      TransfersService.send_money!(sender: a, recipient_handle: b.email_address, amount_minor: 100, mode: "test", context: arm == :on ? ctx : nil)
    end
    ab[arm] << (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t) * 1000.0
  rescue TransfersService::Rejected => e
    (ab[:rejected] ||= Hash.new(0))[e.code] += 1
  end
  pct = ->(xs, q) { xs.empty? ? nil : xs.sort[(q * (xs.size - 1)).round].round(2) }
  out[:send_money_ab] = %i[on off].to_h { |k| [k, { n: ab[k].size, p50_ms: pct.(ab[k], 0.5), p95_ms: pct.(ab[k], 0.95), mean_ms: ab[k].empty? ? nil : (ab[k].sum / ab[k].size).round(2) }] }
  on50, off50 = out[:send_money_ab][:on][:p50_ms], out[:send_money_ab][:off][:p50_ms]
  out[:send_money_ab][:delta_p50_ms] = (on50 - off50).round(2) if on50 && off50
  out[:send_money_ab][:rejected] = ab[:rejected] if ab[:rejected]
  out[:n] = n
  out[:load] = File.read("/proc/loadavg").split.first(3).join(" ") rescue nil
  s.destroy
  puts JSON.generate(out)
end
