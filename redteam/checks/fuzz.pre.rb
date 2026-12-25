# W8 appsec fuzz: personas the fuzzer may hammer. They are NEVER funded, so any posting
# that ever touches one of their accounts means an invalid (fuzzed) request moved money
# (oracle: redteam/checks/fuzz.rb). Mints many keys/tokens so the fuzzer stays under the
# per-key Rack::Attack limits (50/s, 1500/min) without weakening them. Prints ONE JSON line.
N_KEYS = 16
digest = BCrypt::Password.create("fuzz-#{SecureRandom.hex(8)}", cost: 4)   # nobody knows it
mk = lambda do |email, name, role|
  User.find_or_create_by!(email_address: email) { |u| u.assign_attributes(full_name: name, password_digest: digest, role:, kyc_tier: 2, created_at: 3.days.ago) }
end
fuzz_user = mk.("rt-fuzz@redteam.test", "Red Fuzz", "customer")
fuzz_peer = mk.("rt-fuzz-peer@redteam.test", "Red Fuzz Peer", "customer")
owner = mk.("rt-fuzz-owner@redteam.test", "Red Fuzz Owner", "merchant")
[fuzz_user, fuzz_peer].each { |u| Account::MODES.each { |m| u.wallet(m) } }
shop = Merchant.find_or_create_by!(user: owner) { |m| m.assign_attributes(name: "RT Fuzz Shop", fee_bps: 250, settlement_iban: "PK36SCBL0000001123456702", settlement_speed: "daily") }
shop.api_keys.where(revoked_at: nil).update_all(revoked_at: Time.current)   # last run's keys
# rows a PRE-fix run stored ("#<ActionController::Parameters ...>" as an email, before ApiParamGuard):
# the leak scan (fz-02) would keep flagging that stale data, not the current code. Only the fuzz
# shop's own connected accounts are touched; regression: test/integration/w8_appsec_fuzz_test.rb.
stale = shop.connected_accounts.where("email LIKE :q OR name LIKE :q", q: "%#<ActionController::Parameters%")
stale.find_each { |m| m.update_columns(email: "fuzz-stale-#{m.id}@redteam.test", name: "fuzz stale #{m.id}") }
keys = Array.new(N_KEYS) { ApiKey.issue!(merchant: shop, mode: "test").last }
live_key = ApiKey.issue!(merchant: shop, mode: "live").last
tokens = Array.new(N_KEYS) do
  fuzz_user.sessions.create!(ip_address: "redteam-fuzz", user_agent: "redteam-fuzz", second_factor_passed: false, last_seen_at: Time.current)
           .signed_id(purpose: :api, expires_in: 2.hours)
end
puts JSON.generate(user: { id: fuzz_user.id, handle: fuzz_user.handle }, peer: { id: fuzz_peer.id, handle: fuzz_peer.handle },
                   merchant: { id: shop.id, public_id: shop.public_id }, keys:, live_key:, tokens:,
                   entry_hashes: JournalEntry.where.not(entry_hash: nil).order(id: :desc).limit(5).pluck(:entry_hash),
                   started_at: Time.current.iso8601(3))
