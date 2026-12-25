# W8 bots: setup for redteam/suites/bots.rb (runs inside web BEFORE the suite; one JSON line).
# Sandbox (test) book only. Idempotent: personas found-or-created, balances topped up via Ledger.post!.
PASSWORD = "redteam-pass-2026"
MODE = "test"
digest = BCrypt::Password.create(PASSWORD, cost: 4)
trust = Account.system!("bank:trust", MODE)

def bot_user(email, name, digest:, age: 40.days, tier: 2, password_digest: nil)
  u = User.find_or_create_by!(email_address: email) do |x|
    x.assign_attributes(full_name: name, password_digest: password_digest || digest, kyc_tier: tier, created_at: age.ago)
  end
  u.update_columns(password_digest: password_digest || digest, failed_logins: 0, locked_until: nil, frozen_at: nil, frozen_reason: nil)
  Account::MODES.each { |m| u.wallet(m) }
  u
end

def set_balance(acct, target, trust)
  need = target - acct.reload.balance_minor
  return if need.zero?
  lines = need.positive? ? [Ledger.debit(trust, need), Ledger.credit(acct, need)] : [Ledger.debit(acct, -need), Ledger.credit(trust, -need)]
  Ledger.post!(kind: need.positive? ? "topup" : "adjust", mode: acct.mode, reference: "redteam-bots-fund:#{acct.id}:#{SecureRandom.hex(6)}", lines:)
end

# W8 appsec: each history transfer gets its REAL ledger entry (topup + transfer) - a "completed"
# Transfer without a journal entry is a ghost record and failed LedgerVerifier (no_ghost_records)
# for every suite that ran after this setup.
def history!(from, to, amounts)
  trust = Account.system!("bank:trust", "test")
  amounts.each_with_index do |a, i|
    pid = Transfer.new_public_id
    ActiveRecord::Base.transaction(requires_new: true) do
      Ledger.post!(kind: "topup", mode: "test", reference: "redteam-bots-history-fund:#{pid}", lines: [Ledger.debit(trust, a), Ledger.credit(from.wallet("test"), a)])
      entry = Ledger.post!(kind: "transfer", mode: "test", reference: "transfer:#{pid}", description: "#{from.first_name} → #{to.first_name}: history",
                           lines: [Ledger.debit(from.wallet("test"), a), Ledger.credit(to.wallet("test"), a)])
      Transfer.create!(public_id: pid, sender: from, recipient: to, amount_minor: a, mode: "test", status: "completed",
                       note: "history", created_at: (30 - i * 3).days.ago, journal_entry: entry)
    end
  end
end

BotGuard.reset!                     # fresh counters / no stale blocks for this run
# SOC triage of the LAST run: its alerts about botnet addresses (rt-botnet's x.y.240.0/22) are
# closed, so OpsAlerts' "one open alert per key" dedupe cannot hide this run's alarms
RiskAlert.where(rule: %w[honeytoken credential_stuffing_ip bot_pow_refused], status: "open")
         .where("details->>'key' ~ ?", '\.24[0-3]\.[0-9]+(:w[0-9]+)?$').update_all(status: "resolved", updated_at: Time.current)
Honeytoken.plant_defaults!
CanaryAccount.plant!
run = SecureRandom.hex(3)

# ---- benign population: people with history and known payees ----
benign = 12.times.map { |i| bot_user("rt-bot-benign#{i}@redteam.test", "Benign Person #{i}", digest:) }
benign.each { |u| set_balance(u.wallet(MODE), 80_000_00, trust) }
benign.each_with_index do |u, i|
  payees = [benign[(i + 1) % 12], benign[(i + 2) % 12], benign[(i + 5) % 12]]
  payees.each do |p|
    next if Transfer.where(sender: u, recipient: p, mode: MODE).where(note: "history").exists?
    history!(u, p, Array.new(6) { (800 + rand(2_200)) * 100 })
  end
end
# warm the EWMA model with that history now (the job would within 30 s anyway)
FlowAnomaly.run!

# ---- credential stuffing targets ----
stuffed = bot_user("rt-bot-stuffed@redteam.test", "Stuffed Account", digest:, password_digest: BCrypt::Password.create("Summer2024!", cost: 4))
set_balance(stuffed.wallet(MODE), 30_000_00, trust)
targets = 20.times.map { |i| bot_user("rt-bot-target#{i}@redteam.test", "Target #{i}", digest:) }

# ---- account takeover victim (password leaked; no 2FA) + mules ----
ato = bot_user("rt-bot-ato@redteam.test", "ATO Victim", digest:, password_digest: BCrypt::Password.create("Karachi#2025", cost: 4))
ato.sessions.destroy_all
set_balance(ato.wallet(MODE), 60_000_00, trust)
mules = 6.times.map { |i| bot_user("rt-bot-mule#{i}-#{run}@redteam.test", "Mule #{i}", digest:, age: 2.days) }

# ---- LLM-style fraud agent: an aged "clean" account + feeders + a collector ----
# fresh per run: anomaly alerts are deduplicated per account per day, and every run must be measurable
agent = bot_user("rt-bot-agent-#{run}@redteam.test", "Agent Source #{run}", digest:, age: 25.days)
set_balance(agent.wallet(MODE), 200_000_00, trust)
history!(agent, benign[0], [1_500_00, 2_200_00, 1_800_00, 2_000_00, 1_700_00, 1_900_00])
feeders = 5.times.map { |i| bot_user("rt-bot-feeder#{i}-#{run}@redteam.test", "Feeder #{i}", digest:, age: 15.days) }
feeders.each { |f| set_balance(f.wallet(MODE), 30_000_00, trust) }
collector = bot_user("rt-bot-collector-#{run}@redteam.test", "Collector #{run}", digest:, age: 3.days)
boss = bot_user("rt-bot-boss-#{run}@redteam.test", "Boss #{run}", digest:, age: 3.days)
agent_payees = 8.times.map { |i| bot_user("rt-bot-out#{i}-#{run}@redteam.test", "Out #{i}", digest:, age: 4.days) }
FlowAnomaly.run!

# ---- card testing: a merchant + payment link + cards whose numbers "leaked" (no CVV/expiry) ----
owner = bot_user("rt-bot-shop-owner@redteam.test", "Bots Shop Owner", digest:)
owner.update_columns(role: "merchant")
shop = Merchant.find_or_create_by!(user: owner) { |m| m.assign_attributes(name: "RT Bots Shop", fee_bps: 250, settlement_iban: "PK36SCBL0000001123456702", settlement_speed: "daily") }
shop.update_columns(require_signed_requests: false, frozen_at: nil)
link = PaymentLink.where(merchant: shop, mode: MODE, status: "active").where(amount_minor: 150_00).first ||
       PaymentLink.create!(merchant: shop, mode: MODE, amount_minor: 150_00, description: "RT bots link")
holders = 3.times.map { |i| bot_user("rt-bot-cardholder#{i}@redteam.test", "Card Holder #{i}", digest:) }
cards = holders.map do |h|
  set_balance(h.wallet(MODE), 20_000_00, trust)
  h.cards.where(mode: MODE).where.not(status: "closed").update_all(status: "active")
  h.cards.where(mode: MODE, status: "active").first || Card.issue!(h, MODE)
end
# a real cardholder who is NOT attacked: pays normally (false-positive check for card defences)
good_holder = bot_user("rt-bot-goodcard@redteam.test", "Good Card", digest:)
set_balance(good_holder.wallet(MODE), 20_000_00, trust)
good_card = good_holder.cards.where(mode: MODE, status: "active").first || Card.issue!(good_holder, MODE)

# ---- API keys: one plain, one signing-enabled (merchant server), one that REQUIRES signatures ----
shop.api_keys.where(mode: MODE, revoked_at: nil).where("created_at < ?", 1.day.ago).update_all(revoked_at: Time.current)
_, plain_raw = ApiKey.issue!(merchant: shop, mode: MODE)
signed_key, signed_raw = ApiKey.issue!(merchant: shop, mode: MODE)
signing_secret = signed_key.enable_signing!
req_key, req_raw = ApiKey.issue!(merchant: shop, mode: MODE)
req_key.enable_signing!(require: true)

puts JSON.generate(
  run:, password: PASSWORD,
  benign: benign.each_with_index.map { |u, i| { email: u.email_address, payees: [benign[(i + 1) % 12], benign[(i + 2) % 12], benign[(i + 5) % 12]].map(&:email_address) } },
  stuffed: stuffed.email_address, stuffed_password: "Summer2024!", targets: targets.map(&:email_address),
  ato: { email: ato.email_address, password: "Karachi#2025" }, mules: mules.map(&:email_address),
  agent: agent.email_address, feeders: feeders.map(&:email_address), collector: collector.email_address, boss: boss.email_address,
  agent_payees: agent_payees.map(&:email_address),
  shop: { public_id: shop.public_id, link: link.public_id }, leaked_pans: cards.map(&:pan), honey_pan: Honeytoken.decoy_pan,
  good_card: { pan: good_card.pan, cvc: good_card.dynamic_cvv, exp_month: good_card.exp_month, exp_year: good_card.exp_year },
  keys: { plain: plain_raw, signed: signed_raw, signing_secret:, required: req_raw },
  honey: { docs_key: Honeytoken.docs_api_key, env_key: Honeytoken.env_example_key, login: Honeytoken::DECOY_LOGINS.keys.first,
           payee: Honeytoken::DECOY_PAYEES.keys.first },
  ops: { email: "rt-ops@redteam.test" }
)
