# W8 money suite: setup, run INSIDE web before redteam/suites/money.rb (bin/redteam does it).
# Every run gets FRESH personas + merchants (emails carry a run id), so nothing from an
# earlier run (today's sent total, card spend, velocity window, pots) can skew the maths.
# Balances are set through Ledger.post! from bank:trust (the redteam-fund pattern).
# Prints ONE JSON line -> redteam/tmp/money.pre.json (the suite and the oracle read it).
#
# Contains NO secrets: bank callbacks are signed here and only the signatures leave
# (= an attacker who captured real callbacks on the wire).
MODE = "test"
RUN = SecureRandom.hex(4)
PASSWORD = "redteam-pass-2026"
DIGEST = BCrypt::Password.create(PASSWORD, cost: 4)
TRUST = Account.system!("bank:trust", MODE)
started = Time.current

def fund!(acct, target)
  need = target - acct.reload.balance_minor
  return if need.zero?
  lines = need.positive? ? [Ledger.debit(TRUST, need), Ledger.credit(acct, need)] : [Ledger.debit(acct, -need), Ledger.credit(TRUST, -need)]
  Ledger.post!(kind: need.positive? ? "topup" : "adjust", mode: MODE, reference: "redteam-fund:#{acct.id}:#{SecureRandom.hex(6)}", lines:)
end

def token(user) = user.sessions.create!(ip_address: "redteam", user_agent: "redteam", last_seen_at: Time.current).signed_id(purpose: :api, expires_in: 12.hours)

# A signed-in browser session for the attacker box (the login flow itself is attacked by the
# appsec/bots suites; logins are rate limited per IP, so money attacks start already signed in).
def browser_cookie(user)
  s = user.sessions.create!(ip_address: "redteam", user_agent: "qasidpay-redteam/1.0", last_seen_at: Time.current)
  env = Rails.application.env_config.merge("REQUEST_METHOD" => "GET", "HTTP_HOST" => "web", "rack.input" => StringIO.new)
  jar = ActionDispatch::Cookies::CookieJar.build(ActionDispatch::Request.new(env), {})
  jar.signed[:session_id] = s.id
  jar[:session_id]
end

PEOPLE = {}
def person(key, balance: 0, tier: 2, tokens: 5, web: false)
  u = User.create!(email_address: "rt-m-#{key}-#{RUN}@redteam.test", full_name: "RT #{key}", password_digest: DIGEST,
                   role: "customer", kyc_tier: tier, created_at: 3.days.ago)
  w = u.wallet(MODE)
  fund!(w, balance)
  # Each persona pays its OWN payee: one shared payee receiving from 40 senders would (rightly)
  # trip the bots suite's behaviour rule payee_fan_in and turn money races into step-up tests.
  to = User.create!(email_address: "rt-m-#{key}-to-#{RUN}@redteam.test", full_name: "RT #{key} payee", password_digest: DIGEST,
                    role: "customer", kyc_tier: 2, created_at: 30.days.ago) if tokens.positive? || web
  PEOPLE[key] = { id: u.id, email: u.email_address, handle: u.try(:handle), start: balance, to: to&.email_address, to_id: to&.id,
                  tokens: Array.new(tokens) { token(u) }, cookie: (browser_cookie(u) if web) }
  u
end

def merchant!(key, speed:, fee_bps:)
  owner = User.create!(email_address: "rt-m-#{key}-#{RUN}@redteam.test", full_name: "RT #{key}", password_digest: DIGEST,
                       role: "merchant", kyc_tier: 2, created_at: 3.days.ago)
  m = Merchant.create!(user: owner, name: "RT #{key} #{RUN}", fee_bps:, settlement_iban: "PK36SCBL0000001123456702", settlement_speed: speed)
  m.pending_account(MODE); m.settled_account(MODE); m.receivable_account(MODE)
  [m, Array.new(5) { ApiKey.issue!(merchant: m, mode: MODE).last }]
end

def paid!(merchant, customer, amount)
  pi, = PaymentsService.create!(merchant:, mode: MODE, amount_minor: amount, description: "rt setup")
  PaymentsService.confirm!(intent: pi, customer:)
  InstantSettlementService.settle!(pi.reload) if merchant.instant_settlement?
  pi.reload
end

out = { run: RUN, mode: MODE, started_at: started.iso8601(6), password: PASSWORD }
funder = person(:funder, balance: 2_000_000_00, tokens: 1)
friend = person(:friend, balance: 0, tokens: 1)

# ---------- double spend ----------
person(:ds01, balance: 500_00)
person(:ds02, balance: 500_00, web: true)
person(:ds02b, balance: 500_00, web: true)
person(:ds02c, balance: 50_000_00, web: true)
person(:ds03, balance: 500_00, web: true)
u = person(:ds04, balance: 500_00, web: true)
out[:request_token] = RequestsService.create!(requester: friend_u = User.find(PEOPLE[:friend][:id]), amount_minor: 100_00, mode: MODE, payer_handle: u.email_address).token
u = person(:ds05, balance: 500_00, web: true)
split = SplitBillsService.create!(creator: friend_u, mode: MODE, total_minor: 200_00, handles: [u.email_address])
out[:split_token] = split.payment_requests.find_by!(payer: u).token
out[:split_id] = split.public_id

u = person(:ds06, balance: 500_00, web: true)
pot = PotsService.create!(user: u, mode: MODE, name: "rt pot")
PotsService.deposit!(pot:, amount_minor: 500_00, key: "setup")
out[:pot] = pot.public_id
u = person(:ds06b, balance: 2_000_00, web: true)
out[:race_pots] = Array.new(5) { |i| PotsService.create!(user: u, mode: MODE, name: "race #{i}").tap { PotsService.deposit!(pot: _1, amount_minor: 100_00, key: "setup") }.public_id }

u = person(:ds07, balance: 500_00, web: true)
out[:ds07_card] = Card.issue!(u, MODE).id
u = person(:ds07b, balance: 500_00, web: true)
card = Card.issue!(u, MODE)
out[:ds07b_card] = card.id
out[:ds07b_auth] = CardsService.authorize!(card:, amount_minor: 300_00, merchant_name: "RT Terminal").public_id

u = person(:ds08, balance: 500_00, web: true)
q = FxService.quote!(user: u, mode: MODE, sell_currency: "PKR", buy_currency: "USD", sell_minor: 500_00)
q.update_columns(expires_at: 30.minutes.from_now)
out[:fx_quote] = q.public_id
out[:fx_quote_buy] = q.buy_minor
u = person(:ds08b, balance: 500_00, web: true)
out[:fx_quotes_b] = Array.new(5) { FxService.quote!(user: u, mode: MODE, sell_currency: "PKR", buy_currency: "USD", sell_minor: 200_00).tap { _1.update_columns(expires_at: 30.minutes.from_now) }.public_id }

m_daily, k_daily = merchant!(:daily, speed: "daily", fee_bps: 250)
m_inst, k_inst = merchant!(:inst, speed: "instant", fee_bps: 250)
m_payout, k_payout = merchant!(:payout, speed: "daily", fee_bps: 0)
m_mr, k_mr = merchant!(:mr, speed: "instant", fee_bps: 0)
out[:merchants] = { daily: { id: m_daily.id, public_id: m_daily.public_id, keys: k_daily },
                    inst: { id: m_inst.id, public_id: m_inst.public_id, keys: k_inst },
                    payout: { id: m_payout.id, public_id: m_payout.public_id, keys: k_payout },
                    mr: { id: m_mr.id, public_id: m_mr.public_id, keys: k_mr } }

paid!(m_payout, funder, 1_000_00)   # pending = Rs 1,000 exactly (fee 0)

u = person(:ds10, balance: 1_000_00, web: true)
out[:ds10_pi] = paid!(m_inst, u, 1_000_00).public_id
out[:ds11_pi] = paid!(m_inst, funder, 1_000_00).public_id

u = person(:ds12, balance: 500_00)
pi, secret = PaymentsService.create!(merchant: m_daily, mode: MODE, amount_minor: 100_00, description: "rt confirm twice")
out[:ds12] = { pi: pi.public_id, secret: }
person(:ds12b, balance: 500_00)
pi, secret = PaymentsService.create!(merchant: m_daily, mode: MODE, amount_minor: 100_00, description: "rt two customers")
out[:ds12b] = { pi: pi.public_id, secret: }

person(:ds13, balance: 100_000_00)
link = PaymentLink.create!(merchant: m_daily, mode: MODE, description: "rt capped link", amount_minor: 100_00, max_uses: 3)
out[:link] = link.public_id
out[:link_intents] = Array.new(200) { PaymentsService.create!(merchant: m_daily, mode: MODE, amount_minor: 100_00, payment_link: link).then { |p, s| { pi: p.public_id, secret: s } } }

# ---------- idempotency ----------
person(:id01a, balance: 500_00); person(:id01b, balance: 500_00)
person(:id03, balance: 500_00); person(:id05, balance: 500_00)

# ---------- amount abuse ----------
person(:am, balance: 5_000_00)
person(:amweb, balance: 5_000_00, web: true)

# ---------- rounding ----------
person(:rd02, balance: 10_000_00, web: true)
person(:rd03, balance: 0, web: true)
out[:rd04_pi] = paid!(m_inst, funder, 100).public_id     # Rs 1.00 payment (smallest allowed)

# ---------- limits ----------
person(:lim01, balance: 50_000_00)
person(:lim02, balance: 100_000_00, tier: 1)
person(:lim02b, balance: 100_000_00, tier: 1)
person(:lim03, balance: 10_000_00)
r = person(:lim03r, balance: 199_500_00, tier: 1, tokens: 0)
u = person(:lim04, balance: 10_000_00, web: true)
out[:lim04_card] = Card.issue!(u, MODE, daily_limit_minor: 300_00).id
person(:lim05, balance: 0, tier: 1, web: true)

# ---------- mass refunds ----------
mr_pis = Array.new(150) { paid!(m_mr, funder, 100_00).public_id }
m_mr.reload
# W8: while the sandbox book has an active MoneyOutFreeze (#1: only two human ops users may lift it)
# no money can leave, so the cash-out set-up is impossible: the suite SKIPs ds-09 / mr-01 (proven in
# ci by test/services/w8/money_races_test.rb) and the oracle checks the freeze held instead.
out[:money_out_frozen] = MoneyOutFreeze.active?(MODE)
unless out[:money_out_frozen]
  PayoutsService.create!(merchant: m_mr, mode: MODE, amount_minor: m_mr.settled_account(MODE).reload.balance_minor)   # merchant cashes out everything
end
out[:mr_pis] = mr_pis
out[:mr_settled_after_payout] = m_mr.settled_account(MODE).reload.balance_minor
dpi = paid!(m_inst, funder, 500_00)
DisputesService.open!(intent: dpi, reason: "fraudulent")
out[:disputed_pi] = dpi.public_id
out[:big_pi] = paid!(m_inst, funder, 200_00).public_id
out[:over_pi] = paid!(m_inst, funder, 200_00).public_id   # mr-02 only (am-03 may not touch it)

# ---------- bank callbacks (signed LAST: the 300 s tolerance starts now) ----------
person(:wh, balance: 0)
wh_user = User.find(PEOPLE[:wh][:id])
secret = BankClient.webhook_secrets.first
sign = ->(body, t = Time.now.to_i) { "t=#{t},v1=#{OpenSSL::HMAC.hexdigest('SHA256', secret, "#{t}.#{body}")}" }
bt = ->(amount) { BankTransfer.create!(direction: "inbound", mode: MODE, status: "pending", amount_minor: amount, user: wh_user, iban_masked: "PK36 •••• 6702", external_ref: "rtbank_#{SecureRandom.hex(8)}") }
cb = ->(t, status, id = "evt_rt_#{SecureRandom.hex(8)}") { JSON.generate({ id:, type: "transfer.#{status}", data: { external_ref: t.external_ref, status: } }) }
a, b, c, d = bt.(1_000_00), bt.(2_000_00), bt.(3_000_00), bt.(4_000_00)
body_a = cb.(a, "completed")
out[:wh] = {
  a: { bt: a.public_id, body: body_a, sig: sign.(body_a),
       again: (x = cb.(a, "completed")) && { body: x, sig: sign.(x) },               # same transfer, NEW event id
       flip: (y = cb.(a, "failed")) && { body: y, sig: sign.(y) } },                  # later "failed" for a completed top-up
  b_old: (x = cb.(b, "completed")) && { bt: b.public_id, body: x, sig: sign.(x, Time.now.to_i - 600) },
  c: (x = cb.(c, "completed")) && { bt: c.public_id, body: x, sig: sign.(x) },
  d: { bt: d.public_id, completed: Array.new(100) { x = cb.(d, "completed"); { body: x, sig: sign.(x) } },
       failed: Array.new(100) { x = cb.(d, "failed"); { body: x, sig: sign.(x) } } }
}

out[:people] = PEOPLE
out[:friend_email] = PEOPLE[:friend][:email]
out[:shop_b] = { public_id: Merchant.joins(:user).find_by(users: { email_address: "rt-owner-b@redteam.test" })&.public_id }
out[:setup_ms] = ((Time.current - started) * 1000).round
puts JSON.generate(out)
