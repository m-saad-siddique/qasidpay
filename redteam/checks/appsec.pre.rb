# W8 appsec: setup for redteam/suites/appsec.rb (runs inside web BEFORE the suite).
# Dedicated personas rt-as-* (sandbox book). Plants attacker-controlled text - XSS and CSV
# formula payloads - in EVERY free-text field that another person later sees (names, notes,
# merchant names, descriptions, link/plan/invoice titles, beneficiary nicknames, pots, KYC
# fields, dispute notes, connected accounts), the way an attacker would type them into the
# forms/API. The suite then opens every page that renders them (customer, merchant, ops,
# public checkout, explorer, statement CSV/PDF) and checks they come back escaped.
# Also mints the token variants for the tampering attacks. Prints ONE JSON line.
M = "test"
PASSWORD = "redteam-pass-2026"
RUN = SecureRandom.hex(4)
X   = "\"><svg onload=alert(#{RUN})>"                  # attribute breakout + tag
XS  = "<script>alert('#{RUN}')</script>"
XL  = "<a href=javascript:alert(#{RUN})>x</a>"
CSVP = "=HYPERLINK(\"http://evil.test/#{RUN}\",\"x\")"
digest = BCrypt::Password.create(PASSWORD, cost: 4)
trust = Account.system!("bank:trust", M)
errors = {}
def step(errors, name)
  yield
rescue StandardError => e
  errors[name] = "#{e.class}: #{e.message}"[0, 200]
  nil
end

persona = lambda do |key, name, role: "customer", tier: 2|
  u = User.find_or_create_by!(email_address: "rt-as-#{key}@redteam.test") do |x|
    x.assign_attributes(full_name: "rt as #{key}", password_digest: digest, role:, kyc_tier: tier, created_at: 3.days.ago)
  end
  u.update_columns(full_name: name, password_digest: digest, failed_logins: 0, locked_until: nil, frozen_at: nil, frozen_reason: nil, role:, kyc_tier: tier,
                   closed_at: nil, totp_enabled: false, totp_secret: nil, last_totp_step: nil)
  u.sessions.destroy_all
  Account::MODES.each { u.wallet(_1) }
  u
end
P = {
  victim: persona.("victim", "Asv Victim"),
  evil: persona.("evil", "Evil#{X} #{XS}"),
  evilcsv: persona.("evilcsv", "#{CSVP} Csv"),
  stepper: persona.("stepper", "Asv Stepper"),
  payee: persona.("payee", "Asv Payee"),
  payee2: persona.("payee2", "Asv Payee Two"),
  mass: persona.("mass", "Asv Mass", tier: 1),
  owner: persona.("owner", "Asv Shop Owner", role: "merchant"),
  evilshop: persona.("evilshop", "Asv Evil Shop Owner", role: "merchant"),
  ops: persona.("ops", "Asv Ops", role: "ops"),
  mob: persona.("mob", "Asv Mobile")
}
totp = {}
%i[stepper ops].each do |k|
  sec = ROTP::Base32.random
  P[k].update_columns(totp_secret: sec, totp_enabled: true, last_totp_step: nil)
  totp[k] = sec
end
def fund(acct, target, trust)
  need = target - acct.reload.balance_minor
  return if need.zero?
  lines = need.positive? ? [Ledger.debit(trust, need), Ledger.credit(acct, need)] : [Ledger.debit(acct, -need), Ledger.credit(trust, -need)]
  Ledger.post!(kind: need.positive? ? "topup" : "adjust", mode: acct.mode, reference: "rt-as-fund:#{acct.id}:#{SecureRandom.hex(6)}", lines:)
end
{ victim: 50_000_00, evil: 20_000_00, evilcsv: 5_000_00, stepper: 100_000_00, mass: 1_000_00, mob: 50_000_00 }.each { |k, v| fund(P[k].wallet(M), v, trust) }

shop = lambda do |owner, name|
  m = Merchant.find_or_create_by!(user: owner) { _1.assign_attributes(name: "rt as shop", fee_bps: 250, settlement_iban: "PK36SCBL0000001123456702", settlement_speed: "daily") }
  m.update_columns(name:, fee_bps: 250)
  m.update_columns(frozen_at: nil) if m.respond_to?(:frozen_at) && m.frozen_at
  m.api_keys.where(revoked_at: nil).where("created_at < ?", 6.hours.ago).update_all(revoked_at: Time.current)
  m
end
good = shop.(P[:owner], "Asv Good Shop")
evilshop = shop.(P[:evilshop], "Evil Shop#{X}")
key_good = ApiKey.issue!(merchant: good, mode: M).last
key_evil = ApiKey.issue!(merchant: evilshop, mode: M).last

v, e = P[:victim], P[:evil]
obj = {}
# ---- the evil customer's text that the victim / the shop / ops will see
step(errors, "transfer_in") { obj[:transfer_in] = TransfersService.send_money!(sender: e, recipient_handle: v.email_address, amount_minor: 10_00, note: "#{XS}#{X}"[0, 140], mode: M).public_id }
step(errors, "transfer_csv") { TransfersService.send_money!(sender: P[:evilcsv], recipient_handle: v.email_address, amount_minor: 10_00, note: CSVP, mode: M) }
step(errors, "transfer_out") { obj[:transfer_out] = TransfersService.send_money!(sender: v, recipient_handle: e.email_address, amount_minor: 5_00, note: "#{CSVP} back", mode: M).public_id }
step(errors, "request") { obj[:request] = RequestsService.create!(requester: e, amount_minor: 99_00, mode: M, note: "#{XS}#{X}"[0, 140], payer_handle: v.email_address).token }
step(errors, "split") { obj[:split] = SplitBillsService.create!(creator: e, mode: M, total_minor: 300_00, handles: [v.email_address], note: "#{X}#{XS}"[0, 140]).public_id }
step(errors, "pot") { PotsService.create!(user: v, mode: M, name: "Pot#{X}"[0, 60], goal_minor: 1_000_00) }
step(errors, "beneficiary") { RaastService.add_beneficiary!(user: v, nickname: X[0, 40], kind: "alias", raast_alias: "03001234567") }
step(errors, "notification") { Notification.notify!(v, "info", "Note#{X}", "body #{XS}") }
# ---- the evil merchant's text that the victim (checkout) / ops / explorer see
step(errors, "intent") do
  pi, secret = PaymentsService.create!(merchant: evilshop, mode: M, amount_minor: 123_00, description: "Order #{XS}#{X}")
  obj[:intent] = pi.public_id
  obj[:intent_secret] = secret
end
step(errors, "paid_intent") do
  pi, = PaymentsService.create!(merchant: evilshop, mode: M, amount_minor: 50_00, description: "Paid #{XS}")
  PaymentsService.confirm!(intent: pi, customer: v)
  obj[:paid_intent] = pi.public_id
end
step(errors, "link") { obj[:link] = evilshop.payment_links.create!(mode: M, description: "Link #{XS}#{X}", amount_minor: 200_00).public_id }
step(errors, "plan") { obj[:plan] = evilshop.plans.create!(mode: M, name: "Plan #{X}"[0, 80], amount_minor: 300_00).public_id }
step(errors, "invoice") do
  inv = InvoicesService.create!(merchant: evilshop, mode: M, items: [{ "description" => "Item #{XS}#{X}", "amount" => 400_00 }], due_date: Date.current + 20,
                                customer_handle: v.email_address, memo: "Memo #{XL}")
  obj[:invoice_token] = inv.token
end
step(errors, "connected") { ConnectService.create_account!(platform: good, name: "Seller#{X}"[0, 80], mode: M) }
# ---- the evil customer pays the GOOD shop and disputes it: the merchant sees the name + note
step(errors, "dispute") do
  pd, = PaymentsService.create!(merchant: good, mode: M, amount_minor: 70_00, description: "good order")
  PaymentsService.confirm!(intent: pd, customer: e)
  obj[:dispute] = DisputesService.open!(intent: pd.reload, reason: "product_not_received", note: "#{XS}#{X}").public_id
end
step(errors, "good_paid") do
  pg, = PaymentsService.create!(merchant: good, mode: M, amount_minor: 60_00, description: "good order 2")
  PaymentsService.confirm!(intent: pg, customer: e)
  obj[:good_paid] = pg.public_id
end
# ---- ops-side: a KYC application and a risk case carrying the evil text
step(errors, "kyc") do
  e.kyc_applications.where(status: %w[submitted pending_review pending_approval]).update_all(status: "rejected")
  e.update_columns(kyc_tier: 1)
  app = KycService.submit!(user: e, params: { full_name: "Kyc #{X}"[0, 80], father_name: "Father #{XS}"[0, 80], cnic: "42101-#{rand(1_000_000..9_999_999)}-1",
                                                 date_of_birth: "1990-01-01", address: "Addr #{XS}#{X}", cnic_issue_date: "2015-01-01",
                                                 occupation: "Job #{X}"[0, 60], source_of_funds: "salary" })
  obj[:kyc] = app.public_id
  e.update_columns(kyc_tier: 2)
end
step(errors, "risk_case") do
  e.reload
  RiskEngine.flag(e, "account_takeover", "high", :review, "case #{XS}#{X}", amount_minor: 1_00)
  obj[:risk_case] = RiskCase.where(user_id: e.id).order(id: :desc).first&.public_id
end


# ---- signed-in browsers (signed session_id cookie, like the money suite): the sign-in form is
# rate limited per IP and attacked separately (rl-*); strong = 2FA passed for TOTP personas
def browser_cookie(user, strong: false)
  s = user.sessions.create!(ip_address: "redteam", user_agent: "qasidpay-redteam/1.0", last_seen_at: Time.current, second_factor_passed: strong)
  env = Rails.application.env_config.merge("REQUEST_METHOD" => "GET", "HTTP_HOST" => "web", "rack.input" => StringIO.new)
  jar = ActionDispatch::Cookies::CookieJar.build(ActionDispatch::Request.new(env), {})
  jar.signed[:session_id] = s.id
  [jar[:session_id], s]
end
cookies = {}
%i[victim owner evilshop mass ops stepper].each { |k| cookies[k] = browser_cookie(P[k], strong: totp.key?(k)).first }
# a session that has ALREADY been granted a passkey step-up for (transfer, Rs 12,000, payee):
# the suite tries to spend that grant on another amount / payee (dynamic linking)
grant_cookie, grant_session = browser_cookie(P[:stepper], strong: true)
grant_session.grant_step_up!(StepUp.digest(purpose: "transfer", amount_minor: 12_000_00, target: P[:payee].id))
cookies[:stepper_granted] = grant_cookie

# ---- tokens for the tampering attacks
tok = ->(u, **o) { u.sessions.create!(ip_address: "rt-as", user_agent: "rt-as", second_factor_passed: false, last_seen_at: Time.current).signed_id(purpose: :api, **o) }
tokens = { victim: tok.(v, expires_in: 2.hours), stepper: tok.(P[:stepper], expires_in: 2.hours), mass: tok.(P[:mass], expires_in: 2.hours) }
step(errors, "tok_expired") { tokens[:expired] = tok.(v, expires_at: 1.minute.ago) }
step(errors, "tok_wrong_purpose") { tokens[:wrong_purpose] = v.sessions.create!(ip_address: "rt-as", user_agent: "rt-as", last_seen_at: Time.current).signed_id(purpose: :password_reset, expires_in: 1.hour) }
step(errors, "tok_no_purpose") { tokens[:no_purpose] = v.sessions.create!(ip_address: "rt-as", user_agent: "rt-as", last_seen_at: Time.current).signed_id }
step(errors, "tok_revoked") do
  s = v.sessions.create!(ip_address: "rt-as", user_agent: "rt-as", last_seen_at: Time.current)
  tokens[:revoked] = s.signed_id(purpose: :api, expires_in: 1.hour)
  s.destroy
end
step(errors, "tok_other_model") do
  # a USER's signed id with the same purpose: if Session.find_signed ignored the model, it would
  # resolve to whatever session has that id (the id ranges of users and sessions overlap)
  u = User.where(id: Session.select(:id)).order(id: :desc).first || P[:evil]
  tokens[:other_model] = u.signed_id(purpose: :api, expires_in: 1.hour)
  tokens[:other_model_note] = "User##{u.id} signed id; Session##{u.id} exists: #{Session.exists?(u.id)}"
end
# a long-lived token that the victim then logs out (DELETE /session) - must stop working
tokens[:logout] = tok.(v, expires_in: 2.hours)

puts JSON.generate(
  run: RUN, payloads: { x: X, xs: XS, xl: XL, csv: CSVP }, password: PASSWORD, totp:,
  personas: P.transform_values { { id: _1.id, email: _1.email_address, handle: _1.handle, role: _1.role, kyc_tier: _1.kyc_tier } },
  merchants: { good: good.public_id, evil: evilshop.public_id, good_fee_bps: good.fee_bps }, keys: { good: key_good, evil: key_evil },
  tokens:, cookies:, objects: obj, errors:, step_up_threshold: User::STEP_UP_THRESHOLD, started_at: Time.current.iso8601(6)
)
