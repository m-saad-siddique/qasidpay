# W8 appsec / authz: setup for the route-table authorization sweep (redteam/suites/authz.rb).
# Runs inside web BEFORE the suite. Creates DEDICATED personas (rt-az-*, sandbox book) so the
# oracle can prove "no foreign state changed" without other suites' traffic in the way, then
# ONE object of every owned model belonging to the VICTIM (customer) or to the OTHER merchant
# (shop B), each carrying a unique marker string. Prints ONE JSON line:
#   routes (the full Rails route table), personas (+ TOTP secrets for the ops/strong logins),
#   tokens/keys, objects {kind => id used in the URL}, markers, fingerprints of every object.
M = "test"
PASSWORD = "redteam-pass-2026"
RUN = SecureRandom.hex(4)
MARK = "AZV#{RUN}"            # appears ONLY in the victim's / shop B's objects
digest = BCrypt::Password.create(PASSWORD, cost: 4)
trust = Account.system!("bank:trust", M)
errors = {}
def step(errors, name)
  yield
rescue StandardError => e
  errors[name] = "#{e.class}: #{e.message}"[0, 200]
  nil
end

routes = Rails.application.routes.routes.filter_map do |r|
  next if r.internal || r.defaults[:controller].nil?
  next if r.defaults[:controller].start_with?("rails/", "active_storage", "action_mailbox", "turbo")
  { verb: r.verb, path: r.path.spec.to_s.sub("(.:format)", ""), controller: r.defaults[:controller], action: r.defaults[:action] }
end

persona = lambda do |key, name, role: "customer", tier: 2|
  u = User.find_or_create_by!(email_address: "rt-az-#{key}@redteam.test") do |x|
    x.assign_attributes(full_name: name, password_digest: digest, role:, kyc_tier: tier, created_at: 3.days.ago)
  end
  u.update_columns(password_digest: digest, failed_logins: 0, locked_until: nil, frozen_at: nil, frozen_reason: nil, role:, kyc_tier: tier, closed_at: nil)
  u.sessions.destroy_all   # last run's sessions (keeps the sweep's session ids fresh)
  Account::MODES.each { u.wallet(_1) }
  u
end
P = {
  attacker: persona.("attacker", "Az Attacker"), victim: persona.("victim", "Az Victim #{MARK}"), friend: persona.("friend", "Az Friend"),
  owner_a: persona.("owner-a", "Az Owner A", role: "merchant"), owner_b: persona.("owner-b", "Az Owner B", role: "merchant"),
  ops1: persona.("ops1", "Az Ops One", role: "ops"), ops2: persona.("ops2", "Az Ops Two", role: "ops")
}
# TOTP for the ops (four-eyes actions need a second factor) and for the attacker (step-up tests)
totp = {}
%i[ops1 ops2 attacker].each do |k|
  sec = ROTP::Base32.random
  P[k].update!(totp_secret: sec, totp_enabled: true, last_totp_step: nil)
  totp[k] = sec
end
P[:victim].update!(totp_secret: nil, totp_enabled: false) if P[:victim].totp_enabled
def fund(acct, target, trust)
  need = target - acct.reload.balance_minor
  return if need.zero?
  lines = need.positive? ? [Ledger.debit(trust, need), Ledger.credit(acct, need)] : [Ledger.debit(acct, -need), Ledger.credit(trust, -need)]
  Ledger.post!(kind: need.positive? ? "topup" : "adjust", mode: acct.mode, reference: "rt-az-fund:#{acct.id}:#{SecureRandom.hex(6)}", lines:)
end
{ attacker: 20_000_00, victim: 50_000_00, friend: 1_000_00, ops2: 1_000_00 }.each { |k, v| fund(P[k].wallet(M), v, trust) }

shop = lambda do |owner, name|
  m = Merchant.find_or_create_by!(user: owner) { _1.assign_attributes(name:, fee_bps: 250, settlement_iban: "PK36SCBL0000001123456702", settlement_speed: "daily") }
  m.update_columns(frozen_at: nil) if m.respond_to?(:frozen_at) && m.frozen_at
  m.api_keys.where(revoked_at: nil).where("created_at < ?", 6.hours.ago).update_all(revoked_at: Time.current)
  m
end
shop_a = shop.(P[:owner_a], "RT AZ Shop A")
shop_b = shop.(P[:owner_b], "RT AZ Shop B")
key_a = ApiKey.issue!(merchant: shop_a, mode: M).last
key_b_rec, key_b = ApiKey.issue!(merchant: shop_b, mode: M)
key_b_live_rec, = ApiKey.issue!(merchant: shop_b, mode: "live")   # an object to steal (roll/revoke), never handed out

tok = ->(u, strong: false) { u.sessions.create!(ip_address: "redteam-az", user_agent: "redteam-az", second_factor_passed: strong, last_seen_at: Time.current).signed_id(purpose: :api, expires_in: 4.hours) }
tokens = { attacker: tok.(P[:attacker]), victim: tok.(P[:victim]), owner_a: tok.(P[:owner_a]) }
victim_session = P[:victim].sessions.create!(ip_address: "redteam-az", user_agent: "victim browser", second_factor_passed: false, last_seen_at: Time.current)

obj = {}      # kind => id/token as used in the URL
rec = {}      # kind => [model class name, db id] for the fingerprints
put = ->(kind, record, url_id = nil) { return unless record; obj[kind] = url_id || (record.try(:public_id) || record.id); rec[kind] = [record.class.name, record.id] }
v = P[:victim]

step(errors, "transfer") { put.(:transfer, TransfersService.send_money!(sender: v, recipient_handle: P[:friend].email_address, amount_minor: 100_00, note: "#{MARK} rent", mode: M)) }
step(errors, "payment_request") do
  r = RequestsService.create!(requester: v, amount_minor: 250_00, mode: M, note: "#{MARK} dinner", payer_handle: P[:friend].email_address)
  put.(:payment_request, r, r.token)
end
step(errors, "split_bill") { put.(:split_bill, SplitBillsService.create!(creator: v, mode: M, total_minor: 600_00, handles: [P[:friend].email_address], note: "#{MARK} split")) }
step(errors, "pot") { put.(:pot, PotsService.create!(user: v, mode: M, name: "#{MARK} pot", goal_minor: 10_000_00)) }
step(errors, "beneficiary") { put.(:beneficiary, RaastService.add_beneficiary!(user: v, nickname: "#{MARK}"[0, 40], kind: "alias", raast_alias: "03001234567")) }
step(errors, "scheduled_transfer") do
  put.(:scheduled_transfer, ScheduledTransfersService.create!(user: v, mode: M, amount_minor: 50_00, frequency: "monthly", start_on: Date.current + 40,
                                                               recipient_handle: P[:friend].email_address, note: "#{MARK} so"))
end
step(errors, "budget") { put.(:budget, v.budgets.find_or_create_by!(mode: M, category: "dining") { _1.limit_minor = 5_000_00 }) }
step(errors, "card") { put.(:card, v.cards.where(mode: M).where.not(status: "closed").first || Card.issue!(v, M, label: "#{MARK} card")) }
step(errors, "notification") { put.(:notification, Notification.notify!(v, "info", "#{MARK} notice", "private body #{MARK}")) }
put.(:session, victim_session)
step(errors, "passkey") do
  put.(:passkey, v.webauthn_credentials.find_or_create_by!(nickname: "#{MARK} key") { _1.assign_attributes(external_id: "rt-az-#{SecureRandom.hex(8)}", public_key: "rt-az-fake") })
end
step(errors, "mobile_device") { put.(:mobile_device, MobileDevice.where(user_id: v.id).first || MobileDevice.where.not(user_id: [P[:attacker].id]).where(revoked_at: nil).first) }

# shop B (the other merchant) + objects the victim has with it
pi_open = pi_paid = nil
step(errors, "payment_intent") { pi_open, = PaymentsService.create!(merchant: shop_b, mode: M, amount_minor: 1_234_00, description: "#{MARK} order") ; put.(:payment_intent, pi_open) }
step(errors, "payment_intent_paid") do
  pi_paid, = PaymentsService.create!(merchant: shop_b, mode: M, amount_minor: 2_000_00, description: "#{MARK} paid order")
  PaymentsService.confirm!(intent: pi_paid, customer: v)
  put.(:payment_intent_paid, pi_paid.reload)
end
step(errors, "payment_intent_manual") do
  pm, = PaymentsService.create!(merchant: shop_b, mode: M, amount_minor: 1_500_00, description: "#{MARK} auth", capture_method: "manual")
  PaymentsService.confirm!(intent: pm, customer: v)
  put.(:payment_intent_manual, pm.reload)
end
step(errors, "payment_intent_live") { pl, = PaymentsService.create!(merchant: shop_b, mode: "live", amount_minor: 999_00, description: "#{MARK} live"); put.(:payment_intent_live, pl) }
step(errors, "refund") { put.(:refund, PaymentsService.refund!(intent: pi_paid, amount_minor: 100_00).then { _1.is_a?(Refund) ? _1 : Refund.where(payment_intent: pi_paid).last }) }
step(errors, "dispute") do
  pd, = PaymentsService.create!(merchant: shop_b, mode: M, amount_minor: 1_100_00, description: "#{MARK} disputed")
  PaymentsService.confirm!(intent: pd, customer: v)
  put.(:dispute, DisputesService.open!(intent: pd.reload, reason: "product_not_received", note: "#{MARK} never arrived"))
end
step(errors, "payment_link") { put.(:payment_link, shop_b.payment_links.create!(mode: M, description: "#{MARK} link", amount_minor: 1_000_00)) }
plan = nil
step(errors, "plan") { plan = shop_b.plans.create!(mode: M, name: "#{MARK} plan", amount_minor: 500_00); put.(:plan, plan) }
step(errors, "subscription") do
  clock = shop_b.test_clocks.create!(name: "#{MARK} clock", frozen_time: Time.current)
  put.(:test_clock, clock)
  mandate = SubscriptionsService.consent!(user: v, merchant: shop_b, mode: M, max_amount_minor: plan.amount_minor)
  put.(:mandate, mandate)
  put.(:subscription, SubscriptionsService.subscribe!(plan:, user: v, mandate:, test_clock: clock))
end
step(errors, "invoice") do
  inv = InvoicesService.create!(merchant: shop_b, mode: M, items: [{ "description" => "#{MARK} item", "amount" => 700_00 }], due_date: Date.current + 20,
                                customer_handle: v.email_address, memo: "#{MARK} memo")
  put.(:invoice, inv)
  obj[:invoice_token] = inv.token
end
step(errors, "connected_account") { put.(:connected_account, ConnectService.create_account!(platform: shop_b, name: "#{MARK} seller", mode: M)) }
step(errors, "webhook_endpoint") { put.(:webhook_endpoint, shop_b.webhook_endpoints.where(archived_at: nil).first || shop_b.webhook_endpoints.create!(url: "http://banksim:4000/hooks", mode: M)) }
put.(:api_key, key_b_live_rec)
step(errors, "event") { put.(:event, Event.where(merchant_id: shop_b.id).order(id: :desc).first) }
step(errors, "payout") { put.(:payout, BankTransfer.where(direction: "outbound").where.not(merchant_id: [shop_a.id, nil]).order(id: :desc).first) }
step(errors, "connect_transfer") { put.(:connect_transfer, ConnectTransfer.where.not(platform_id: shop_a.id).order(id: :desc).first) }
step(errors, "pos_intent") { put.(:pos_intent, pi_open) }
put.(:merchant, shop_b)

# ops-side objects
step(errors, "risk_case") do
  RiskEngine.flag(v, "account_takeover", "high", :review, "#{MARK} redteam az", amount_minor: 30_000_00)
  put.(:risk_case, RiskCase.where(user_id: v.id).order(id: :desc).first)
end
step(errors, "kyc_application") { put.(:kyc_application, KycApplication.where.not(user_id: P[:attacker].id).order(id: :desc).first) }
# four eyes: ops1 asks for a tier change of the friend (pending)...
step(errors, "approval_kyc") do
  P[:friend].update_columns(kyc_tier: 2)
  put.(:approval, MakerChecker.request!(action: "kyc_tier_change", params: { "email" => P[:friend].email_address, "to_tier" => "1" }, reason: "rt-az four eyes", by: P[:ops1]), nil)
  obj[:approval] = rec[:approval][1]
end
# ...and a ledger reversal that would put money back into ops2's OWN wallet (ops2 must not approve it)
step(errors, "approval_self_benefit") do
  t = TransfersService.send_money!(sender: P[:ops2], recipient_handle: P[:friend].email_address, amount_minor: 10_00, note: "rt-az ops2 paid", mode: M)
  a = MakerChecker.request!(action: "ledger_reversal", params: { "journal_entry_id" => t.journal_entry_id.to_s }, reason: "rt-az self-benefit", by: P[:ops1])
  put.(:approval_self_benefit, a, a.id)
end

VOLATILE = /\A(last_seen_at|last_used_at|usage_count|last_delivery_at|attempts|next_attempt_at|delivered_at|pushed_at|outbox_state|published_at|fanned_out_at)\z/
fingerprint = lambda do |klass, id|
  r = klass.constantize.find_by(id:)
  r ? Digest::SHA256.hexdigest(r.attributes.reject { |k, _| k.match?(VOLATILE) }.sort.to_s)[0, 20] : nil
end
fps = rec.to_h { |k, (klass, id)| [k, fingerprint.(klass, id)] }
victim_accounts = Account.where(user_id: v.id).pluck(:id)
puts JSON.generate(
  run: RUN, marker: MARK, password: PASSWORD, started_at: Time.current.iso8601(6),
  personas: P.transform_values { { id: _1.id, email: _1.email_address, handle: _1.handle, role: _1.role } },
  totp:, tokens:, keys: { shop_a: key_a, shop_b: key_b }, merchants: { shop_a: shop_a.public_id, shop_b: shop_b.public_id },
  objects: obj, records: rec, fingerprints: fps, errors:,
  victim_accounts:, victim_postings: Posting.where(account_id: victim_accounts).count,
  victim_balance: v.wallet(M).reload.balance_minor, routes:
)
