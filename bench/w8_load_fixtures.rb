# W8 load fixtures (soak / spike / chaos / burst): customers with session tokens + their emails
# (P2P pairs i -> i+1), N API keys of the instant merchant Chai Corner (spreads the per-key
# 50/s + 1500/min limits honestly; production limits are not raised).
#   docker compose exec -T web sh -c 'cat > /tmp/f.rb && bin/rails runner /tmp/f.rb' < bench/w8_load_fixtures.rb | grep '^{' > bench/w8_load_fixtures.json
#   BENCH_PREFIX=<pool>: run bench/fixtures.rb with the same BENCH_PREFIX first (creates + funds 30-day-old users)
n_users = Integer(ENV.fetch("W8_USERS", "1000"))
keys_n = Integer(ENV.fetch("W8_KEYS", "24"))
m = Merchant.find_by!(name: "Chai Corner")
raise "Chai Corner must be an instant merchant" unless m.settlement_speed == "instant"
keys = keys_n.times.map { ApiKey.issue!(merchant: m, mode: "test").last }
trust = Account.system!("bank:trust", "test")
pfx = ENV.fetch("BENCH_PREFIX", "bench")   # a fresh pool per drill (bench/fixtures.rb BENCH_PREFIX=...): no risk history between runs
users = User.where("email_address ~ ?", "^#{pfx}[0-9]+@bench[.]test$").order(:id).limit(n_users).to_a
raise "no users with prefix #{pfx}: run bench/fixtures.rb with BENCH_PREFIX=#{pfx} first" if users.empty?
tokens = users.map do |u|
  w = u.wallet("test")
  if w.reload.balance_minor < 50_000_00
    Ledger.post!(kind: "topup", mode: "test", reference: "w8-load-fund:#{u.id}:#{Time.current.to_i}",
                 lines: [Ledger.debit(trust, 200_000_00), Ledger.credit(w, 200_000_00)])
  end
  u.sessions.create!(ip_address: "bench", user_agent: "k6-w8-load", second_factor_passed: false, last_seen_at: nil)   # nil: the API never refreshes last_seen_at, so a 15-min idle clock would kill a 30-min soak (finding in W8-parts/load.md)
   .signed_id(purpose: :api, expires_in: 12.hours)
end
puts JSON.generate(api_keys: keys, tokens:, emails: users.map(&:email_address), merchant_id: m.public_id)
