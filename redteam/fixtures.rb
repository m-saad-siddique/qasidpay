# W8 red team: personas for the attack suites, in the SANDBOX (test) book only.
# Run inside web (bin/redteam does this before every suite, so tokens are always fresh):
#   docker compose exec -T web sh -c 'cat > /tmp/f.rb && bin/rails runner /tmp/f.rb' < redteam/fixtures.rb > redteam/tmp/fixtures.json
# Idempotent: users/merchants are found-or-created; balances are topped up to a target
# through Ledger.post! (never by writing balance columns). Prints ONE JSON line.
PASSWORD = "redteam-pass-2026"
MODE = "test"
digest = BCrypt::Password.create(PASSWORD, cost: 4)
trust = Account.system!("bank:trust", MODE)

# Every suite starts from clean throttle / bot-guard counters. Without this, `bin/redteam all`
# leaks one suite's deliberate abuse into the next (appsec's brute-force tries put the platform
# "under login attack" and use up logins/ip, so authz's honest persona sign-ins got PoW-gated or
# 429). Suites that attack the limits prime their own counters, so no defence is weakened.
Rack::Attack.cache.store.clear if defined?(Rack::Attack)
BotGuard.reset! if defined?(BotGuard)
# Rails' own `rate_limit` (SessionsController: 10 sign-ins / 3 min per IP, and the others) keeps
# its counters in Solid Cache, not in Rack::Attack's store: appsec's sign-in attacks from the
# attacker box used up that IP's budget, so authz's persona logins right after were bounced to
# /session/new (az-login FAIL in `bin/redteam all`, while authz alone was green).
if defined?(SolidCache::Entry)
  SolidCache::Entry.where("key LIKE ?", "%:rate-limit:%").delete_all
end

def rt_user(email, name, role: "customer", tier: 2, digest:)
  User.find_or_create_by!(email_address: email) do |u|
    u.assign_attributes(full_name: name, password_digest: digest, role:, kyc_tier: tier, created_at: 3.days.ago)
  end.tap do |u|
    u.update_columns(password_digest: digest, failed_logins: 0, locked_until: nil)   # a previous brute-force suite may have locked it
  end
end

# Top a wallet up (or down) to exactly `target` paisa so race maths is exact every run.
def set_balance(acct, target, trust)
  need = target - acct.reload.balance_minor
  return if need.zero?
  ref = "redteam-fund:#{acct.id}:#{SecureRandom.hex(6)}"
  lines = need.positive? ? [Ledger.debit(trust, need), Ledger.credit(acct, need)] : [Ledger.debit(acct, -need), Ledger.credit(trust, -need)]
  Ledger.post!(kind: need.positive? ? "topup" : "adjust", mode: acct.mode, reference: ref, lines:)
end

def token_for(user, strong: false)
  s = user.sessions.create!(ip_address: "redteam", user_agent: "redteam", second_factor_passed: strong, last_seen_at: Time.current)
  s.signed_id(purpose: :api, expires_in: 12.hours)
end

people = {
  attacker: rt_user("rt-attacker@redteam.test", "Red Attacker", digest:),
  victim:   rt_user("rt-victim@redteam.test", "Red Victim", digest:),
  racer:    rt_user("rt-racer@redteam.test", "Red Racer", digest:),          # exactly Rs 500 for double-spend races
  payer:    rt_user("rt-payer@redteam.test", "Red Payer", digest:),
  friend:   rt_user("rt-friend@redteam.test", "Red Friend", digest:),
  owner_a:  rt_user("rt-owner-a@redteam.test", "Red Owner A", role: "merchant", digest:),
  owner_b:  rt_user("rt-owner-b@redteam.test", "Red Owner B", role: "merchant", digest:),
  ops:      rt_user("rt-ops@redteam.test", "Red Ops", role: "ops", digest:),
  ops2:     rt_user("rt-ops2@redteam.test", "Red Ops Two", role: "ops", digest:),
  sx_applicant: rt_user("rt-sx-applicant@redteam.test", "Red Applicant", tier: 1, digest:)   # W8 layers: KYC / onboarding screening
}
people.each_value { |u| Account::MODES.each { |m| u.wallet(m) } }
# W8 layers (sanctions): the applicant is frozen by a listed-identity KYC attempt each run - start clean.
people[:sx_applicant].update_columns(kyc_tier: 1, frozen_at: nil, frozen_reason: nil, role: "customer")

shop_a = Merchant.find_or_create_by!(user: people[:owner_a]) { |m| m.assign_attributes(name: "RT Instant Shop", fee_bps: 250, settlement_iban: "PK36SCBL0000001123456702", settlement_speed: "instant") }
shop_b = Merchant.find_or_create_by!(user: people[:owner_b]) { |m| m.assign_attributes(name: "RT Daily Shop", fee_bps: 250, settlement_iban: "PK36SCBL0000001123456702", settlement_speed: "daily") }

set_balance(people[:attacker].wallet(MODE), 50_000_00, trust)
set_balance(people[:victim].wallet(MODE), 50_000_00, trust)
set_balance(people[:racer].wallet(MODE), 500_00, trust)
set_balance(people[:payer].wallet(MODE), 200_000_00, trust)
set_balance(people[:friend].wallet(MODE), 10_000_00, trust)

keys = {}
[[:shop_a, shop_a], [:shop_b, shop_b]].each do |name, m|
  m.api_keys.where(mode: MODE, revoked_at: nil).where("created_at < ?", 1.day.ago).update_all(revoked_at: Time.current)   # no key piles
  _, raw = ApiKey.issue!(merchant: m, mode: MODE)
  keys[name] = raw
end

out = {
  password: PASSWORD, mode: MODE,
  users: people.transform_values { |u| { id: u.id, email: u.email_address, handle: u.try(:handle), role: u.role } },
  tokens: people.transform_values { |u| token_for(u) },
  strong_tokens: people.slice(:attacker, :victim).transform_values { |u| token_for(u, strong: true) },
  merchants: { shop_a: { id: shop_a.id, public_id: shop_a.public_id, owner: :owner_a, speed: shop_a.settlement_speed },
               shop_b: { id: shop_b.id, public_id: shop_b.public_id, owner: :owner_b, speed: shop_b.settlement_speed } },
  api_keys: keys,
  generated_at: Time.current.iso8601
}
puts JSON.generate(out)
