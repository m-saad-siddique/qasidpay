# Creates benchmark users in the SANDBOX (test) book and prints JSON fixtures.
#   docker compose exec -T web bin/rails runner bench/fixtures.rb > bench/fixtures.json
N = Integer(ENV.fetch("BENCH_USERS", "2000"))
PFX = ENV.fetch("BENCH_PREFIX", "bench")   # W8: a fresh user pool (e.g. benchq) gives a run with no recent-history risk signals
digest = BCrypt::Password.create("bench-password-2026", cost: 4)   # one hash, reused: setup speed only
now = Time.current
rows = N.times.map { |i| { full_name: "Bench User #{i}", email_address: "#{PFX}#{i}@bench.test", password_digest: digest,
                           role: "customer", kyc_tier: 2, created_at: now - 30.days, updated_at: now } }
User.insert_all(rows, unique_by: :email_address)
users = User.where("email_address ~ ?", "^#{PFX}[0-9]+@bench[.]test$").order(:id).to_a
# W8: benchmark users are established customers (a 2-day-old account paying new people is a risk signal)
User.where(id: users.map(&:id)).where("created_at > ?", 20.days.ago).update_all(created_at: 30.days.ago)
trust = Account.system!("bank:trust", "test")
tokens = users.map do |u|
  w = u.wallet("test")
  Ledger.post!(kind: "topup", mode: "test", reference: "bench-fund:#{u.id}:#{now.to_i}",
               lines: [Ledger.debit(trust, 100_000_00), Ledger.credit(w, 100_000_00)]) if w.reload.balance_minor < 10_000_00
  s = u.sessions.create!(ip_address: "bench", user_agent: "k6", second_factor_passed: false, last_seen_at: Time.current)
  s.signed_id(purpose: :api, expires_in: 12.hours)
end
# Special accounts for the race scenarios: exactly Rs 500 to spend.
victim = User.find_or_create_by!(email_address: "race-victim@bench.test") { |u| u.assign_attributes(full_name: "Race Victim", password_digest: digest, kyc_tier: 2, created_at: 2.days.ago) }
vw = victim.wallet("test")
need = 500_00 - vw.reload.balance_minor
if need.positive?
  Ledger.post!(kind: "topup", mode: "test", reference: "bench-victim:#{now.to_f}", lines: [Ledger.debit(trust, need), Ledger.credit(vw, need)])
elsif need.negative?
  Ledger.post!(kind: "adjust", mode: "test", reference: "bench-victim-out:#{now.to_f}", lines: [Ledger.debit(vw, -need), Ledger.credit(trust, -need)])
end
vs = victim.sessions.create!(ip_address: "bench", user_agent: "k6", last_seen_at: Time.current)
merchant = Merchant.first
_, key = ApiKey.issue!(merchant:, mode: "test")
puts JSON.generate(tokens:, emails: users.map(&:email_address), victim_token: vs.signed_id(purpose: :api, expires_in: 12.hours),
                   victim_email: victim.email_address, api_key: key, merchant_id: merchant.public_id)
