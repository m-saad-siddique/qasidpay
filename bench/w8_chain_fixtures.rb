# W8 chain load fixtures: N API keys for the instant merchant (spreads the per-key 50/s + 1500/min
# limits honestly - prod limits stay as they are) + session tokens for the bench customers.
#   docker compose exec -T web bin/rails runner bench/w8_chain_fixtures.rb > bench/w8_chain_fixtures.json
#   (run bench/fixtures.rb once first: it creates and funds the bench users)
keys_n = Integer(ENV.fetch("W8_KEYS", "16"))
m = Merchant.find_by!(name: "Chai Corner")
raise "Chai Corner must be an instant merchant" unless m.settlement_speed == "instant"
keys = keys_n.times.map { ApiKey.issue!(merchant: m, mode: "test").last }
trust = Account.system!("bank:trust", "test")
users = User.where("email_address LIKE 'bench%@bench.test'").order(:id).limit(Integer(ENV.fetch("W8_USERS", "2000"))).to_a
tokens = users.map do |u|
  w = u.wallet("test")
  if w.reload.balance_minor < 20_000_00
    Ledger.post!(kind: "topup", mode: "test", reference: "w8-chain-fund:#{u.id}:#{Time.current.to_i}",
                 lines: [Ledger.debit(trust, 200_000_00), Ledger.credit(w, 200_000_00)])
  end
  u.sessions.create!(ip_address: "bench", user_agent: "k6-w8-chain", second_factor_passed: false, last_seen_at: Time.current)
   .signed_id(purpose: :api, expires_in: 12.hours)
end
puts JSON.generate(api_keys: keys, tokens:, merchant_id: m.public_id)
