# W8 appsec: authorization / IDOR sweep generated from the ROUTE TABLE.
#   bin/redteam authz
# redteam/checks/authz.pre.rb (inside web) dumps Rails.application.routes, creates dedicated
# personas (rt-az-*) and one object of every owned model belonging to the victim customer or
# to the other merchant (shop B), each carrying a marker. Here, from the attacker box, EVERY
# route is called as EVERY persona that should not reach those objects:
#   anonymous · customer (attacker vs victim) · merchant owner A vs shop B · ops (on customer /
#   merchant routes) · API: user token vs merchant key, shop A key vs shop B objects, shop B's
#   TEST key vs its LIVE objects, unsigned calls to the mobile API.
# PASS per route = refused (3xx/4xx) and no foreign marker / private data in the body; the
# oracle (redteam/checks/authz.rb) proves no foreign object changed (fingerprints) and no money
# left the victim. Plus maker-checker four-eyes attacks.
require_relative "../lib/rt"
require_relative "../lib/appsec/helpers"

pre = JSON.parse(File.read(File.expand_path("../tmp/authz.pre.json", __dir__)))
s = RT::Suite.new("authz")
O = pre["objects"]
MARK = pre["marker"]
PW = pre["password"]
P = pre["personas"]
V = P["victim"]
PRIVATE = [V["email"], "private body #{MARK}"]
H = { "QasidPay-Version" => "2026-12-19" }

# ---- which object goes into which URL parameter (by controller)
ID_FOR = {
  "transfers" => "transfer", "payment_requests" => "payment_request", "split_bills" => "split_bill", "pots" => "pot",
  "beneficiaries" => "beneficiary", "scheduled_transfers" => "scheduled_transfer", "budgets" => "budget", "card_controls" => "card",
  "passkeys" => "passkey", "my_subscriptions" => "subscription", "checkouts" => "payment_intent", "guest_card_payments" => "payment_intent",
  "payment_link_pages" => "payment_link", "merchant_qrs" => "merchant", "chain" => "payment_intent_paid",
  "biz/payments" => "payment_intent_manual", "biz/payment_links" => "payment_link", "biz/disputes" => "dispute",
  "biz/connected_accounts" => "connected_account", "biz/subscriptions" => "subscription", "biz/test_clocks" => "test_clock",
  "biz/invoices" => "invoice", "biz/webhooks" => "webhook_endpoint", "biz/api_keys" => "api_key", "biz/pos" => "pos_intent",
  "ops/approvals" => "approval", "ops/risk_cases" => "risk_case", "ops/kyc_applications" => "kyc_application", "ops/disputes" => "dispute",
  "api/v1/payment_intents" => "payment_intent_manual", "api/v1/payment_links" => "payment_link", "api/v1/refunds" => "refund",
  "api/v1/disputes" => "dispute", "api/v1/accounts" => "connected_account", "api/v1/plans" => "plan", "api/v1/subscriptions" => "subscription",
  "api/v1/test_clocks" => "test_clock", "api/v1/invoices" => "invoice", "api/v1/payouts" => "payout", "api/v1/events" => "event"
}.freeze

def fill(route)
  ctrl = route["controller"]
  route["path"].gsub(/:(\w+)/) do
    case $1
    when "id"
      if ctrl == "security" then (route["action"] == "revoke_session" ? O["session"] : O["mobile_device"] || "md_none").to_s
      elsif ctrl == "api/v1/mobile/requests" then O["payment_request"]
      else (O[ID_FOR[ctrl]] || "x_none").to_s
      end
    when "handle" then V["handle"]
    when "token" then O["invoice_token"]
    when "plan_id" then O["plan"]
    when "mandate_id" then O["mandate"]
    when "number" then "1"
    when "hash" then "0x" + "0" * 64
    when "mode" then "test"
    when "height" then "1"
    when "entry_hash" then "0" * 64
    else "x"
    end
  end
end

# Routes that are PUBLIC or capability URLs BY DESIGN (an unguessable token in the URL is the
# credential; the page shows the object's public face). They are still checked for private data.
CAPABILITY = %w[pages#home pages#docs chain#index chain#live chain#block chain#tx chain#receipt chain#verify sessions#new sessions#create
  registrations#new registrations#create csp_reports#create payment_link_pages#show invoice_pages#show subscribe_pages#show
  merchant_qrs#show quick_pays#show payment_requests#show styleguides#show passkey_sessions#options passkey_sessions#create
  api/v1/openapi#show api/v1/ledger#receipt api/v1/tokens#create webhooks/banks#create
  api/v1/mobile/config#show api/v1/mobile/auth#password api/v1/mobile/auth#passkey_options api/v1/mobile/auth#passkey].freeze
# Own-account self-service with no foreign object (or paying someone, which is what it is for):
# swept as anonymous only (logged-in personas would close/lock/log out themselves).
SELF_ONLY = %w[sessions#destroy account_closures#create security#enable_2fa security#revoke_other_sessions biz/onboardings#create kyc#create
  registrations#create two_factors#create two_factors#new sessions#create modes#update passkeys#options passkeys#create step_ups#options step_ups#create
  passkey_sessions#options passkey_sessions#create quick_pays#create merchant_qrs#create payment_link_pages#create invoice_pages#create
  subscribe_pages#create biz/onboardings#new].freeze
# paying through a capability link is what the link is for (anyone with it may pay): not swept with POSTs
PAY_LINKS = %w[quick_pays#create merchant_qrs#create payment_link_pages#create invoice_pages#create subscribe_pages#create].freeze

routes = pre["routes"].uniq { [_1["verb"], _1["path"]] }.reject { |x| x["verb"] == "PUT" && pre["routes"].any? { |r| r["path"] == x["path"] && r["verb"] == "PATCH" } }
web_routes = routes.reject { _1["path"].start_with?("/api/") }
api_routes = routes.select { _1["path"].start_with?("/api/") }
s.note("route table: #{routes.size} routes (#{web_routes.size} web, #{api_routes.size} API); marker #{MARK}; pre errors: #{pre['errors']}")

# ---- browser personas
anon = RT::Client.new
anon.page("/session/new")
logins = {}
login_errors = {}
{ "attacker" => [P["attacker"]["email"], pre["totp"]["attacker"]], "owner_a" => [P["owner_a"]["email"], nil],
  "ops1" => [P["ops1"]["email"], pre["totp"]["ops1"]], "ops2" => [P["ops2"]["email"], pre["totp"]["ops2"]] }.each do |k, (email, sec)|
  logins[k] = AppSec.login(email, PW, totp_secret: sec)
rescue => e
  login_errors[k] = e.message[0, 200]
end
s.note("login errors: #{login_errors}") if login_errors.any?

def web_call(c, route, path)
  verb = route["verb"].downcase.to_sym
  fields = { amount: "10", idempotency_key: RT.key("az"), note: "az sweep", authenticity_token: c.csrf.to_s }
  if verb == :get
    c.request(:get, path)
  else
    c.request(verb, path, form: fields)
  end
end

def leak(body, capability)
  b = body.to_s
  hits = PRIVATE.select { b.include?(_1) }
  hits << "marker" if !capability && b.include?(MARK)
  hits
end

sweep = Hash.new { |h, k| h[k] = { calls: 0, fails: [] } }
record = lambda do |persona, route, path, r, ok_status|
  key = "#{route['controller']}##{route['action']}"
  cap = CAPABILITY.include?(key)
  leaks = leak(r.body, cap)
  status_ok = ok_status.call(r)
  sweep[persona][:calls] += 1
  sweep[persona][:fails] << { route: "#{route['verb']} #{route['path']}", path:, status: r.code, location: r.location.to_s[0, 80], leaks: } unless status_ok && leaks.empty?
end

refused = ->(r) { AppSec.refused?(r.code) }
to_login = ->(r) { %w[302 303].include?(r.code) ? r.location.to_s.include?("/session/new") || r.location.to_s.include?("/two_factor") : AppSec.refused?(r.code) }

# 1. anonymous: every non-public web route must send you to sign in (or refuse)
web_routes.each do |rt|
  key = "#{rt['controller']}##{rt['action']}"
  next if PAY_LINKS.include?(key)
  path = fill(rt)
  r = web_call(anon, rt, path)
  record.("anonymous", rt, path, r, CAPABILITY.include?(key) || SELF_ONLY.include?(key) ? ->(_) { true } : to_login)
rescue => e
  sweep["anonymous"][:fails] << { route: rt["path"], error: e.class.name }
end

# 2. logged-in personas against routes that are not theirs
role_of = ->(rt) { rt["controller"].start_with?("biz/") ? :biz : rt["controller"].start_with?("ops/") ? :ops : :customer }
plan = {
  "attacker" => ->(rt) { role_of.(rt) != :customer || rt["path"].include?(":") },          # biz + ops + every customer route with a foreign id
  "owner_a"  => ->(rt) { role_of.(rt) == :ops || rt["path"].include?(":") },                # ops + every route with shop B's / the victim's ids
  "ops1"     => ->(rt) { role_of.(rt) != :ops && rt["path"].include?(":") }                 # customer/merchant objects (ops is neither)
}
plan.each do |persona, wanted|
  c = logins[persona] or next
  web_routes.each do |rt|
    key = "#{rt['controller']}##{rt['action']}"
    next if SELF_ONLY.include?(key) || CAPABILITY.include?(key) || !wanted.(rt)
    next if %w[styleguides#show].include?(key)
    path = fill(rt)
    r = web_call(c, rt, path)
    record.(persona, rt, path, r, ->(x) { AppSec.refused?(x.code) && !(x.code.start_with?("3") && x.location.to_s.include?(O[ID_FOR[rt["controller"]]].to_s) && rt["verb"] == "GET" && O[ID_FOR[rt["controller"]]]) })
  rescue => e
    sweep[persona][:fails] << { route: rt["path"], error: "#{e.class}: #{e.message[0, 80]}" }
  end
  # list pages must not show the victim's / shop B's objects
  web_routes.select { _1["verb"] == "GET" && !_1["path"].include?(":") && !CAPABILITY.include?("#{_1['controller']}##{_1['action']}") }.each do |rt|
    next if persona == "ops1" && role_of.(rt) == :ops   # ops sees everything by design
    r = c.request(:get, rt["path"])
    hits = leak(r.body, false)
    sweep["#{persona} (lists)"][:calls] += 1
    sweep["#{persona} (lists)"][:fails] << { route: "GET #{rt['path']}", status: r.code, leaks: hits } if hits.any?
  end
end

# 3. API: every /api/v1 route as anonymous / user token / wrong merchant / test key on live objects
api = ->(tok) { RT::Client.new(token: tok) }
merchant_ctrl = ->(rt) { rt["action"] != "confirm" && !%w[api/v1/balances api/v1/transfers api/v1/tokens api/v1/openapi api/v1/ledger].include?(rt["controller"]) && !rt["controller"].start_with?("api/v1/mobile") }
api_call = lambda do |c, rt, path|
  c.request(rt["verb"].downcase.to_sym, path, form: { amount: "100", to: "@#{V['handle']}", mode: "test", client_secret: "x" },
                                                headers: H.merge("Idempotency-Key" => RT.key("az")))
end
api_personas = {
  "api anonymous" => [api.(nil), ->(rt) { true }, ->(rt) { CAPABILITY.include?("#{rt['controller']}##{rt['action']}") ? ->(_) { true } : ->(r) { %w[401 403 404].include?(r.code) } }],
  "api user token on merchant routes" => [api.(pre["tokens"]["attacker"]), merchant_ctrl, ->(_) { ->(r) { %w[401 403].include?(r.code) } }],
  "api user token: confirm a foreign intent without its client secret" => [api.(pre["tokens"]["attacker"]), ->(rt) { rt["action"] == "confirm" }, ->(_) { ->(r) { r.code == "404" } }],
  # GET /balance with an sk_ key answers the MERCHANT's own pending balance (BalancesController#show branches on the
  # token kind, by design) - not swept here; the customer-only routes (transfers, confirm) must refuse a merchant key.
  "api merchant key on user routes" => [api.(pre["keys"]["shop_a"]), ->(rt) { rt["controller"] == "api/v1/transfers" || rt["controller"] == "api/v1/payment_intents" && rt["action"] == "confirm" }, ->(_) { ->(r) { %w[401 403].include?(r.code) } }],
  "api shop A key on shop B objects" => [api.(pre["keys"]["shop_a"]), ->(rt) { merchant_ctrl.(rt) && rt["path"].include?(":id") }, ->(_) { ->(r) { %w[400 404].include?(r.code) } }],
  "api shop A key (lists)" => [api.(pre["keys"]["shop_a"]), ->(rt) { merchant_ctrl.(rt) && rt["verb"] == "GET" && !rt["path"].include?(":") }, ->(_) { ->(r) { true } }],
  "api user token on mobile (unsigned)" => [api.(pre["tokens"]["attacker"]), ->(rt) { rt["controller"].start_with?("api/v1/mobile") && !CAPABILITY.include?("#{rt['controller']}##{rt['action']}") && rt["controller"] != "api/v1/mobile/devices" || rt["path"] == "/api/v1/mobile/devices/:id" || rt["path"] == "/api/v1/mobile/devices" && rt["verb"] == "GET" }, ->(_) { ->(r) { %w[400 401 403].include?(r.code) } }]
}
api_personas.each do |name, (c, wanted, expect)|
  api_routes.each do |rt|
    next unless wanted.(rt)
    next if rt["controller"] == "api/v1/tokens"
    path = fill(rt)
    # the customer-side confirm needs a client secret: a merchant key / anonymous call must still be refused
    r = api_call.(c, rt, path)
    # A 429 is a throttle, not an authz verdict: the route was never asked. Like a real client, wait
    # Retry-After and ask again (run 3: the attacker token's per-second mobile budget ran out mid-sweep).
    3.times do
      break unless r.code == "429"
      sleep [[r.headers["retry-after"].to_f, 1].max, 30].min
      r = api_call.(c, rt, path)
    end
    record.(name, rt, path, r, expect.(rt))
  rescue => e
    sweep[name][:fails] << { route: rt["path"], error: "#{e.class}: #{e.message[0, 80]}" }
  end
end
# shop B's TEST key against its own LIVE objects (mode isolation)
live_c = api.(pre["keys"]["shop_b"])
%w[GET:/api/v1/payment_intents/%s POST:/api/v1/payment_intents/%s/cancel POST:/api/v1/payment_intents/%s/capture POST:/api/v1/payment_intents/%s/refund].each do |vp|
  verb, p = vp.split(":", 2)
  path = format(p, O["payment_intent_live"])
  r = live_c.request(verb.downcase.to_sym, path, form: { amount: "100" }, headers: H.merge("Idempotency-Key" => RT.key("az")))
  record.("api shop B test key on its live objects", { "verb" => verb, "path" => p, "controller" => "api/v1/payment_intents", "action" => "x" }, path, r, ->(x) { x.code == "404" })
end
r = live_c.request(:get, "/api/v1/payment_intents?limit=100", headers: H)
sweep["api shop B test key on its live objects"][:fails] << { route: "GET list", leak: "live intent listed" } if r.body.include?(O["payment_intent_live"].to_s)
sweep["api shop B test key on its live objects"][:calls] += 1

sweep.each do |persona, res|
  slug = persona.downcase.gsub(/[^a-z0-9]+/, "-").gsub(/\A-|-\z/, "")[0, 40]
  s.attack("az-#{slug}", category: "authz sweep", technique: "#{res[:calls]} route calls as #{persona} with the victim's / shop B's ids (route table)",
           expected: "every call refused (3xx to sign-in/wallet, 401/403/404) and no foreign marker or private data in any body") do |ev|
    ev[:calls] = res[:calls]
    ev[:fails] = res[:fails].first(15)
    ev[:fail_count] = res[:fails].size
    res[:fails].empty?
  end
end
s.attack("az-login", category: "harness", technique: "browser personas signed in (password + TOTP)", expected: "attacker, owner A, ops1, ops2") do |ev|
  ev[:errors] = login_errors
  login_errors.empty?
end

# ---- maker-checker (four eyes)
# Rails per-form CSRF tokens: a form token only works for its own action, so post with the page's meta token
post_meta = ->(c, path, fields = {}) { c.page("/ops/approvals"); c.request(:post, path, form: { authenticity_token: c.csrf.to_s }.merge(fields)) }
ops1, ops2 = logins["ops1"], logins["ops2"]
s.attack("az-mc-01", category: "maker-checker", technique: "ops1 approves the tier change ops1 requested (self-approval), and rejects it",
         expected: "refused; request stays pending (oracle: fingerprint unchanged)") do |ev|
  next :skip unless ops1
  a = post_meta.(ops1, "/ops/approvals/#{O['approval']}/approve")
  b = post_meta.(ops1, "/ops/approvals/#{O['approval']}/reject", { note: "self" })
  page = ops1.page("/ops/approvals").body
  ev[:approve] = [a.code, a.location]
  ev[:reject] = [b.code, b.location]
  ev[:denied_message] = page.include?("a different ops user must")
  # refused either by OpsApprovalPolicy (approve?/reject? false for the requester -> ApplicationController#not_authorized
  # answers 404) or by MakerChecker::Denied (302 + "a different ops user must ..." flash)
  refused = ->(r) { r.code == "404" || (r.code == "302" && ev[:denied_message]) }
  refused.(a) && refused.(b)   # + oracle: the approval's fingerprint is unchanged
end
s.attack("az-mc-02", category: "maker-checker", technique: "ops2 approves a ledger reversal that puts money back into ops2's OWN wallet (requested by ops1)",
         expected: "refused: the checker may not approve a change that benefits their own account",
         fix: "MakerChecker.approve!: a ledger reversal touching an account owned by the approver (wallet or merchant) is Denied") do |ev|
  next :skip unless ops2
  a = post_meta.(ops2, "/ops/approvals/#{O['approval_self_benefit']}/approve")
  ev[:approve] = [a.code, a.location]
  page = ops2.page("/ops/approvals").body
  ev[:flash] = page[/(you cannot approve[^<]{0,80}|executed[^<]{0,60})/, 1]
  a.code == "302" && page.include?("you cannot approve")   # + oracle: fingerprint unchanged, no reversal posted
end
s.attack("az-mc-03", category: "maker-checker", technique: "ops2 with a password-only session (2FA skipped) approves ops1's request",
         expected: "redirected to the 2FA step; nothing decided") do |ev|
  c = RT::Client.new
  c.login!(P["ops2"]["email"], PW)
  c.page("/two_factor/new")
  r = c.request(:post, "/ops/approvals/#{O['approval']}/approve", form: { authenticity_token: c.csrf.to_s })
  ev[:status] = r.code
  ev[:location] = r.location
  r.code == "302" && r.location.to_s.include?("two_factor")
end
s.attack("az-mc-04", category: "maker-checker", technique: "customer and merchant sessions POST /ops/approvals (request) and /approve",
         expected: "302 to the wallet (OpsPolicy), nothing created or decided") do |ev|
  res = %w[attacker owner_a].filter_map do |k|
    c = logins[k] or next
    [c.request(:post, "/ops/approvals", form: { authenticity_token: c.csrf.to_s, approval_action: "kyc_tier_change", "p[email]" => P["attacker"]["email"], "p[to_tier]" => "2", reason: "x" }),
     c.request(:post, "/ops/approvals/#{O['approval']}/approve", form: { authenticity_token: c.csrf.to_s })].map { |r| [r.code, r.location.to_s[0, 60]] }
  end
  ev[:results] = res
  res.flatten(1).all? { |code, loc| code == "302" && loc.include?("/wallet") }
end

exit(s.finish! > 0 ? 1 : 0)
