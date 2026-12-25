# W3: profile the hottest request (POST /api/v1/transfers) inside the real app
# process, with Vernier (GVL-aware sampling profiler, Firefox-profiler JSON).
#
#   docker compose exec -T -e N=600 web sh -c 'cat > /tmp/p.rb && bin/rails runner /tmp/p.rb' < script/perf/profile_transfer.rb
#   docker compose exec -T web cat /tmp/transfer-profile.json > docs/evidence/W3-flame-transfer.json
#   python3 script/perf/top_frames.py docs/evidence/W3-flame-transfer.json
#
# The requests go through the whole Rack stack (Rack::Attack + Redis, routing,
# auth, idempotency, risk rules, Ledger.post!) - everything except Puma's socket.
# Each request uses a different bench sender so the velocity rule never fires.
require "vernier"

n = Integer(ENV.fetch("N", 600))
users = User.where("email_address LIKE 'bench%@bench.test'").order(:id).limit(n + 51).to_a
abort "run bench/fixtures.rb first" if users.size < n + 51
tokens = users.map { |u| u.sessions.create!(ip_address: "bench", user_agent: "profile", last_seen_at: Time.current).signed_id(purpose: :api, expires_in: 1.hour) }
app = Rails.application
out = nil

# FLOW=payment profiles the hot-merchant path instead: merchant creates an intent
# (API key), a customer confirms it (session token).
if ENV["FLOW"] == "payment"
  merchant = Merchant.first
  _, api_key = ApiKey.issue!(merchant:, mode: "test")
  out = "/tmp/payment-profile.json"
  call = lambda do |i|
    env = Rack::MockRequest.env_for("/api/v1/payment_intents", method: "POST", params: { amount: "25000", description: "profile" },
      "HTTP_AUTHORIZATION" => "Bearer #{api_key}", "HTTP_IDEMPOTENCY_KEY" => "prof-#{SecureRandom.hex(10)}", "HTTP_HOST" => "web", "REMOTE_ADDR" => "10.8.0.1")
    status, _, body = app.call(env)
    raise "create #{status}" unless status == 201
    pi = JSON.parse(body.each.to_a.join); body.close if body.respond_to?(:close)
    env = Rack::MockRequest.env_for("/api/v1/payment_intents/#{pi["id"]}/confirm", method: "POST", params: { client_secret: pi["client_secret"] },
      "HTTP_AUTHORIZATION" => "Bearer #{tokens[i]}", "HTTP_IDEMPOTENCY_KEY" => "prof-#{SecureRandom.hex(10)}", "HTTP_HOST" => "web", "REMOTE_ADDR" => "10.9.#{i / 250}.#{i % 250}")
    status, _, body = app.call(env)
    body.close if body.respond_to?(:close)
    raise "confirm #{status}" unless status == 200
  end
end

call ||= lambda do |i|
  env = Rack::MockRequest.env_for("/api/v1/transfers", method: "POST",
    params: { to: users[(i + 1) % users.size].email_address, amount: "150", mode: "test" },
    "HTTP_AUTHORIZATION" => "Bearer #{tokens[i]}", "HTTP_IDEMPOTENCY_KEY" => "prof-#{SecureRandom.hex(10)}",
    "HTTP_HOST" => "web", "REMOTE_ADDR" => "10.9.#{i / 250}.#{i % 250}")
  status, _, body = app.call(env)
  body.close if body.respond_to?(:close)
  raise "unexpected #{status}" unless status == 201
end

# Count SQL per request (the regression guard uses the same idea).
queries = 0
by_kind = Hash.new { |h, k| h[k] = [0, 0.0] }   # statement kind -> [count, ms]
sub = ActiveSupport::Notifications.subscribe("sql.active_record") do |_, start, finish, _, p|
  next if p[:name] == "SCHEMA"
  kind = p[:sql][/\A\s*(\w+(?:\s+\w+)?)/, 1].to_s.upcase.sub(/\A(SELECT|INSERT|UPDATE)\b.*/, '\\1')
  kind = "#{kind} #{p[:sql][/\b(?:FROM|INTO|UPDATE)\s+"?(\w+)/i, 1]}" if %w[SELECT INSERT UPDATE].include?(kind)
  by_kind[kind][0] += 1
  by_kind[kind][1] += (finish - start) * 1000
  queries += 1 unless p[:sql].start_with?("BEGIN", "COMMIT", "SAVEPOINT", "RELEASE", "ROLLBACK")
end
50.times { |i| call.(n + i) }   # warm-up (YJIT compiles, caches fill)
queries = 0
by_kind.clear

gc0 = GC.stat
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
Vernier.profile(out: out || "/tmp/transfer-profile.json", interval: 200) { n.times { |i| call.(i) } }
ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000
ActiveSupport::Notifications.unsubscribe(sub)

puts({ requests: n, ms_per_request: (ms / n).round(2), sql_per_request: (queries.to_f / n).round(1),
       yjit: defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled?, zjit: defined?(RubyVM::ZJIT) && RubyVM::ZJIT.enabled?,
       gc_count: GC.stat(:count) - gc0[:count], gc_ms_per_request: ((GC.stat(:time) - gc0[:time]).to_f / n).round(3),
       gc_share_pct: ((GC.stat(:time) - gc0[:time]) * 100.0 / ms).round(1), sql_ms_per_request: (by_kind.values.sum(&:last) / n).round(2),
       sql_by_kind: by_kind.sort_by { -_2[1] }.first(18).to_h { |k, (c, t)| [k, { per_req: (c.to_f / n).round(2), ms_per_req: (t / n).round(3) }] }, malloc: (ENV["LD_PRELOAD"].to_s.include?("jemalloc") ? "jemalloc" : "glibc") }.to_json)
