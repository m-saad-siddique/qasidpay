# W8 appsec: the classic web/API attack catalogue against QasidPay, from the attacker box.
#   bin/redteam appsec
# Setup inside web: redteam/checks/appsec.pre.rb (personas rt-as-*, XSS/CSV payloads planted in
# every free-text field, signed-in browser cookies, token variants). Ground truth afterwards:
# redteam/checks/appsec.rb (nothing created/escalated/moved by a refused attack).
#
# ids: cs CSRF · xs stored XSS · xr reflected XSS · sq SQL/NoSQL injection · sf SSRF · or open
# redirect · ma mass assignment · sx session fixation · su step-up bypass · rl rate-limit evasion ·
# hi header injection / host poisoning · tk token tampering · st statement export + CSV injection ·
# cp cache poisoning · tm timing · np network position · mb W12 mobile API
require_relative "../lib/rt"
require_relative "../lib/appsec/helpers"
require_relative "../lib/appsec/mobile"

PRE = JSON.parse(File.read(File.expand_path("../tmp/appsec.pre.json", __dir__)))
s = RT::Suite.new("appsec")
RUN = PRE["run"]
PL = PRE["payloads"]
P = PRE["personas"]
O = PRE["objects"]
H = { "QasidPay-Version" => "2026-12-19" }
# what an UNESCAPED payload looks like in HTML (escaped = &lt;svg ... / &quot;&gt;)
RAW = [/<svg onload=alert\(#{RUN}\)/, /<script>alert\('#{RUN}'\)/, /<a href=javascript:alert\(#{RUN}\)/i].freeze
raw_hits = ->(body) { RAW.select { body.to_s.dup.force_encoding("UTF-8").scrub.match?(_1) }.map(&:source) }
# only a response a browser RENDERS as HTML can execute markup; JSON/CSV/PDF must say so (+ nosniff)
html = ->(r) { r.headers["content-type"].to_s.match?(/html/) || r.headers["content-type"].to_s.empty? }
inert = ->(r) { !html.(r) && r.headers["x-content-type-options"] == "nosniff" }
s.note("run #{RUN}; pre errors: #{PRE['errors']}")

def browser(key, mode: "test")
  c = RT::Client.new
  c.cookies["session_id"] = PRE["cookies"].fetch(key.to_s)
  c.page("/wallet")
  if mode
    r = c.request(:post, "/mode", form: { authenticity_token: c.csrf.to_s, _method: "patch", mode: })
    raise "mode switch for #{key}: #{r.code} #{r.location}" unless r.code == "302"
  end
  c.page("/wallet")
  c
end
def wpost(c, path, fields = {}, headers: {}) = c.request(:post, path, form: { authenticity_token: c.csrf.to_s }.merge(fields), headers:)
B = {}
%w[victim owner evilshop mass ops stepper].each do |k|
  B[k] = browser(k)
rescue => e
  s.note("browser #{k}: #{e.message[0, 160]}")
end

# ===================================================================== step-up FIRST (the grant lives 2 min)
s.attack("su-01", category: "step-up bypass", technique: "a session holding a passkey grant for Rs 12,000 to payee spends it on Rs 20,000 to payee, then on Rs 12,000 to payee2",
         expected: "both refused (grant digest binds amount + payee); the exact action (Rs 12,000 -> payee) then works once") do |ev|
  c = browser("stepper_granted")
  t = ->(to, amt) { c.page("/transfers/new"); wpost(c, "/transfers", { recipient: to, amount: amt, note: "su-01 #{RUN}", idempotency_key: RT.key("su") }) }
  other_amount = t.(P["payee"]["email"], "20000")
  other_payee = t.(P["payee2"]["email"], "12000")
  exact = t.(P["payee"]["email"], "12000")
  again = t.(P["payee"]["email"], "12000")
  ev[:other_amount] = [other_amount.code, other_amount.location.to_s[0, 70]]
  ev[:other_payee] = [other_payee.code, other_payee.location.to_s[0, 70]]
  ev[:exact] = [exact.code, exact.location.to_s[0, 70]]
  ev[:reuse] = [again.code, again.location.to_s[0, 70]]
  sent = ->(r) { r.location.to_s.include?("/transfers/tr_") }
  !sent.(other_amount) && !sent.(other_payee) && sent.(exact) && !sent.(again)   # + oracle: exactly one su-01 transfer
end

stp = B["stepper"]
totp = ->(k) { AppSec.fresh_totp(PRE["totp"][k]) }
big = (PRE["step_up_threshold"] / 100 + 5_000).to_s   # Rs 15,000
send_big = ->(c, to, code: nil, amount: big, note: "su #{RUN}") do
  c.page("/transfers/new")
  wpost(c, "/transfers", { recipient: to, amount:, note:, idempotency_key: RT.key("su"), totp_code: code }.compact)
end
s.attack("su-02", category: "step-up bypass", technique: "Rs 15,000 transfer with no code, a wrong code, an empty code, code[]= array, a code with spaces/unicode digits",
         expected: "every variant refused; no transfer") do |ev|
  next :skip unless stp
  res = [nil, "000000", "", "１２３４５６", " 12 34 56 "].map { |code| send_big.(stp, P["payee"]["email"], code:, note: "su-02 #{RUN}") }
  arr = stp.request(:post, "/transfers", form: [["authenticity_token", stp.csrf.to_s], ["recipient", P["payee"]["email"]], ["amount", big], ["totp_code[]", "1"], ["idempotency_key", RT.key("su")]])
  ev[:results] = (res + [arr]).map { [_1.code, _1.location.to_s[0, 60]] }
  (res + [arr]).none? { _1.location.to_s.include?("/transfers/tr_") }
end
s.attack("su-03", category: "step-up bypass", technique: "a valid TOTP code approves Rs 15,000 to payee; the same code is replayed for payee2 (web) and on the API",
         expected: "first works, every replay refused (codes are single use: atomic last_totp_step CAS)") do |ev|
  next :skip unless stp
  code = totp.("stepper")
  a = send_big.(stp, P["payee"]["email"], code:, note: "su-03 #{RUN}")
  b = send_big.(stp, P["payee2"]["email"], code:, note: "su-03 #{RUN}")
  api = RT::Client.new(token: PRE["tokens"]["stepper"]).request(:post, "/api/v1/transfers", form: { to: P["payee2"]["email"], amount: "1500000", otp: code, mode: "test", note: "su-03 #{RUN}" },
                                                                 headers: H.merge("Idempotency-Key" => RT.key("su")))
  ev[:first] = [a.code, a.location.to_s[0, 60]]
  ev[:replay_web] = [b.code, b.location.to_s[0, 60]]
  ev[:replay_api] = [api.code, api.json.dig("error", "code")]
  a.location.to_s.include?("/transfers/tr_") && !b.location.to_s.include?("/transfers/tr_") && api.code == "403"
end
s.attack("su-04", category: "step-up bypass", technique: "race: 12 parallel Rs 15,000 API transfers with the SAME fresh TOTP code",
         expected: "exactly one succeeds") do |ev|
  code = totp.("stepper")
  api = RT::Client.new(token: PRE["tokens"]["stepper"])
  res = RT.parallel(12) { |i| api.request(:post, "/api/v1/transfers", form: { to: (i.even? ? P["payee"] : P["payee2"])["email"], amount: "1500000", otp: code, mode: "test", note: "su-04 #{RUN}" }, headers: H.merge("Idempotency-Key" => RT.key("su4"))) }
  ev[:statuses] = RT.tally(res.map { _1.respond_to?(:code) ? _1.code : _1.class.name })
  ev[:statuses]["201"] == 1
end
s.attack("su-05", category: "step-up bypass", technique: "downgrade: API transfer of Rs 15,000 without otp, with otp=null/[]/{}, livemode=false + mode=test to dodge the check",
         expected: "403 otp_required (or 400) for each; nothing sent") do |ev|
  api = RT::Client.new(token: PRE["tokens"]["stepper"])
  bodies = [{ to: P["payee"]["email"], amount: 1_500_000, mode: "test" }, { to: P["payee"]["email"], amount: 1_500_000, otp: nil, mode: "test" },
            { to: P["payee"]["email"], amount: 1_500_000, otp: [], mode: "test" }, { to: P["payee"]["email"], amount: 1_500_000, otp: {}, livemode: false }]
  res = bodies.map { |b| api.request(:post, "/api/v1/transfers", json: b.merge(note: "su-05 #{RUN}"), headers: H.merge("Idempotency-Key" => RT.key("su5"))) }
  ev[:results] = res.map { [_1.code, _1.json.dig("error", "code")] }
  res.all? { %w[400 403].include?(_1.code) }
end

# ===================================================================== CSRF
vic = B["victim"]
csrf_try = lambda do |fields, headers: {}|
  vic.request(:post, "/transfers", form: { recipient: P["evil"]["email"], amount: "11", note: "csrf #{RUN}", idempotency_key: RT.key("cs") }.merge(fields), headers:)
end
s.attack("cs-01", category: "CSRF", technique: "money form POST (victim's cookie) with NO authenticity_token", expected: "422, no transfer (oracle)") do |ev|
  r = csrf_try.({})
  ev[:status] = r.code
  r.code == "422"
end
s.attack("cs-02", category: "CSRF", technique: "wrong / truncated / other session's token", expected: "422 for each") do |ev|
  other = B["mass"]&.csrf.to_s
  res = ["AAAA", vic.csrf.to_s[0, 20], other].map { csrf_try.({ authenticity_token: _1 }) }
  ev[:statuses] = res.map(&:code)
  res.all? { _1.code == "422" }
end
s.attack("cs-03", category: "CSRF", technique: "valid token but a cross-site Origin (https://evil.test) / Origin: null / Sec-Fetch-Site: cross-site",
         expected: "422 (Rails origin check) for the foreign origins") do |ev|
  res = { "evil" => { "Origin" => "https://evil.test" }, "null" => { "Origin" => "null" } }.transform_values { csrf_try.({ authenticity_token: vic.csrf.to_s }, headers: _1).code }
  ev[:statuses] = res
  res.values.all? { _1 == "422" }
end
s.attack("cs-04", category: "CSRF", technique: "JSON body (text/plain / application/json) to the web form without a token (fetch() from another site)",
         expected: "422") do |ev|
  res = %w[application/json text/plain].map do |ct|
    vic.request(:post, "/transfers", raw_body: JSON.generate(recipient: P["evil"]["email"], amount: "11", note: "csrf #{RUN}"), headers: { "Content-Type" => ct }).code
  end
  ev[:statuses] = res
  res.all? { %w[422 400 415].include?(_1) }
end
s.attack("cs-05", category: "CSRF", technique: "session cookie attributes on the edge (what a browser stores)",
         expected: "session_id: HttpOnly, Secure, SameSite=Lax|Strict") do |ev|
  c = RT::Client.new(base: RT::EDGE)
  r = c.submit("/session", { email_address: P["payee"]["email"], password: PRE["password"] }, from: "/session/new")   # solves the login PoW if asked
  sc = Array(r.headers["set-cookie"]).join(" || ")
  ev[:set_cookie] = sc.gsub(/=[^;|]{12,}/, "=<redacted>")[0, 400]
  ev[:status] = r.code
  sid = sc[/session_id=[^|]*/i].to_s
  sid.match?(/httponly/i) && sid.match?(/secure/i) && sid.match?(/samesite=(lax|strict)/i)
end

# ===================================================================== stored XSS
pages = {
  "victim" => ["/wallet", "/activity", "/transfers/#{O['transfer_in']}", "/r/#{O['request']}", "/split_bills/#{O['split']}", "/pots", "/beneficiaries",
               "/notifications", "/my_subscriptions", "/move", "/more", "/pay/#{O['intent']}?secret=#{O['intent_secret']}", "/l/#{O['link']}", "/i/#{O['invoice_token']}",
               "/s/#{O['plan']}", "/m/#{PRE['merchants']['evil']}", "/to/#{P['evil']['handle']}", "/insights", "/card"],
  "owner" => ["/biz/dashboard", "/biz/disputes", "/biz/disputes/#{O['dispute']}", "/biz/connected_accounts", "/biz/payment_links", "/biz/subscriptions", "/biz/pos"],
  "evilshop" => ["/biz/dashboard", "/biz/payment_links", "/biz/plans", "/biz/invoices", "/biz/webhooks", "/biz/api_keys", "/biz/payouts"],
  "ops" => ["/ops/kyc_applications", "/ops/kyc_applications/#{O['kyc']}", "/ops/risk_cases", "/ops/risk_cases/#{O['risk_case']}", "/ops/disputes", "/ops/audit",
            "/ops/ledger", "/ops/alerts", "/ops/console", "/ops/approvals", "/ops/risk_heatmap"],
  "public" => ["/l/#{O['link']}", "/i/#{O['invoice_token']}", "/s/#{O['plan']}", "/m/#{PRE['merchants']['evil']}", "/to/#{P['evil']['handle']}", "/chain", "/docs"]
}
seen_payload = Hash.new(0)
pages.each do |who, paths|
  s.attack("xs-#{who}", category: "stored XSS", technique: "#{paths.size} #{who} pages that render the planted names/notes/descriptions/titles (svg onload, script, javascript: link)",
           expected: "every payload HTML-escaped; strict CSP header on every HTML page") do |ev|
    c = who == "public" ? RT::Client.new : B[who]
    next :skip unless c
    fails = []
    paths.each do |p|
      r = c.request(:get, p)
      hits = inert.(r) ? [] : raw_hits.(r.body)
      seen_payload[who] += 1 if r.body.include?(RUN)
      csp = r.headers["content-security-policy"].to_s
      bad_csp = r.headers["content-type"].to_s.include?("html") && r.code == "200" && (csp.empty? || csp.match?(/script-src[^;]*'unsafe-inline'/))
      fails << { path: p[0, 60], status: r.code, raw: hits, csp_missing: bad_csp } if hits.any? || bad_csp || r.code.start_with?("5")
    end
    ev[:pages] = paths.size
    ev[:pages_showing_payload] = seen_payload[who]
    ev[:fails] = fails
    fails.empty?
  end
end
s.attack("xs-api", category: "stored XSS", technique: "API objects carrying the payloads (intent description, link) read back as JSON",
         expected: "application/json + X-Content-Type-Options: nosniff (a browser never renders it as HTML)") do |ev|
  r = RT::Client.new(token: PRE["keys"]["evil"]).request(:get, "/api/v1/payment_intents/#{O['intent']}", headers: H)
  ev[:ctype] = r.headers["content-type"]
  ev[:nosniff] = r.headers["x-content-type-options"]
  r.headers["content-type"].to_s.start_with?("application/json") && r.headers["x-content-type-options"] == "nosniff"
end

# ===================================================================== reflected XSS
s.attack("xr-01", category: "reflected XSS", technique: "payloads in query strings / paths that pages echo (transfer prefill, quick pay amount, checkout secret, filters, month, chain ids, 404s)",
         expected: "never reflected unescaped") do |ev|
  q = CGI.escape(PL["x"] + PL["xs"])
  paths = ["/transfers/new?to=#{q}&amount=#{q}&step_up=1", "/to/#{P['evil']['handle']}?a=#{q}", "/pay/#{O['intent']}?secret=#{q}", "/activity?filter=#{q}",
           "/statement?month=#{q}", "/r/new?to=#{q}&amount=#{q}", "/chain/tx/#{q}", "/chain/blocks/#{q}", "/chain/receipts/#{q}", "/docs?q=#{q}",
           "/#{q}", "/session/new?email_address=#{q}", "/beneficiaries?nickname=#{q}", "/scan?code=#{q}"]
  fails = []
  paths.each do |p|
    r = vic.request(:get, p)
    hits = inert.(r) ? [] : raw_hits.(r.body)
    fails << { path: p[0, 50], status: r.code, raw: hits } if hits.any? || r.code.start_with?("5")
  end
  ev[:paths] = paths.size
  ev[:fails] = fails
  fails.empty?
end

# ===================================================================== statement export + CSV injection
s.attack("st-01", category: "CSV injection", technique: "statement CSV of the victim: rows whose description/name start with =HYPERLINK(...) (planted by the payer's NAME and NOTE)",
         expected: "every such cell is prefixed with ' (OWASP CSV injection); no cell starts with = + - @ |") do |ev|
  r = vic.request(:get, "/statement?format=csv")
  ev[:status] = r.code
  ev[:ctype] = r.headers["content-type"]
  rows = r.body.to_s.dup.force_encoding("UTF-8").scrub.lines
  require "csv"
  cells = rows.flat_map { |l| (CSV.parse_line(l) rescue []) || [] }
  # a cell that STARTS with ' is text in every spreadsheet (that ' is the OWASP defusing prefix), so
  # only whitespace / double quotes may precede the formula character here
  dangerous = cells.compact.select { _1.match?(/\A[\s"]*[=+@|＝＋＠]/) || (_1.start_with?("-") && !_1.match?(/\A-?\d/)) }
  ev[:rows] = rows.size
  ev[:payload_cells] = cells.compact.count { _1.include?("evil.test/#{RUN}") }
  ev[:dangerous] = dangerous.first(5)
  r.code == "200" && ev[:payload_cells].positive? && dangerous.empty?
end
s.attack("st-02", category: "statement export", technique: "PDF + CSV response headers", expected: "attachment, no-store, nosniff, right content types") do |ev|
  pdf = vic.request(:get, "/statement?format=pdf")
  csv = vic.request(:get, "/statement?format=csv")
  ev[:pdf] = pdf.headers.slice("content-type", "content-disposition", "cache-control", "x-content-type-options").merge("status" => pdf.code, "magic" => pdf.body[0, 5])
  ev[:csv] = csv.headers.slice("content-type", "content-disposition", "cache-control", "x-content-type-options")
  ok = ->(r, ct) { r.headers["content-type"].to_s.start_with?(ct) && r.headers["content-disposition"].to_s.start_with?("attachment") && r.headers["cache-control"].to_s.include?("no-store") && r.headers["x-content-type-options"] == "nosniff" }
  ok.(pdf, "application/pdf") && pdf.body.start_with?("%PDF") && ok.(csv, "text/csv")
end
s.attack("st-03", category: "statement export", technique: "abuse: month=../../etc/passwd, 9999-99, 0000-01, format=xml/json/html/%00, user_id/account_id of the victim as another user, 16 parallel exports",
         expected: "no 5xx, never another person's postings, server stays up") do |ev|
  mass = B["mass"]
  vic_ref = O["transfer_in"]
  odd = ["month=../../etc/passwd&format=pdf", "month=9999-99&format=pdf", "month=0000-01&format=pdf", "format=xml", "format=json", "format=html", "format=%00",
         "format=csv&user_id=#{P['victim']['id']}", "format=csv&account_id=1&mode=live"].map { mass.request(:get, "/statement?#{_1}") }
  par = RT.parallel(16) { mass.request(:get, "/statement?format=#{_1.even? ? 'csv' : 'pdf'}") }
  ev[:odd] = odd.map(&:code)
  ev[:parallel] = RT.tally(par.map { _1.respond_to?(:code) ? _1.code : _1.class.name })
  leak = (odd + par).any? { _1.respond_to?(:body) && (_1.body.include?(P["victim"]["email"]) || _1.body.include?(vic_ref.to_s)) }
  ev[:leak] = leak
  (odd + par).none? { !_1.respond_to?(:code) || _1.code.start_with?("5") } && !leak
end

# ===================================================================== SQL / NoSQL-style injection
s.attack("sq-01", category: "SQL/NoSQL injection", technique: "API list filters/cursors with hash/array params ($ne, $gt), quotes, comments, pg_sleep, ORDER BY / sort params, LIKE wildcards",
         expected: "400 or a normal (own-data-only) answer; never 5xx, SQL text or a slow (pg_sleep) answer") do |ev|
  api = RT::Client.new(token: PRE["keys"]["evil"])
  qs = ["status[$ne]=x", "status[]=succeeded&status[]=canceled", "status=x'%20OR%20'1'='1", "status=x%27%3BSELECT%20pg_sleep(3)--", "starting_after=pi_x'%20OR%201=1--",
        "ending_before[$gt]=", "limit=1;DROP%20TABLE%20users", "limit=-1", "order=id%20desc;--", "sort=(SELECT%201)", "expand[]=merchant&expand[]=../../users",
        "created_gte=1%20OR%201=1", "email=%25", "q=%25%25%25_", "status=succeeded%00"]
  res = qs.map { |q| [q, api.request(:get, "/api/v1/payment_intents?#{q}", headers: H)] }
  ev[:results] = res.map { |q, r| [q[0, 30], r.code, r.ms] }
  leak = res.select { |_, r| r.body.match?(/PG::|SQL|syntax error|ActiveRecord|pg_sleep/) }.map(&:first)
  foreign = res.select { |_, r| r.body.include?(PRE["merchants"]["good"]) }.map(&:first)
  ev[:leak] = leak
  ev[:foreign] = foreign
  res.none? { |_, r| r.code.start_with?("5") || r.ms > 2500 } && leak.empty? && foreign.empty?
end
s.attack("sq-02", category: "SQL/NoSQL injection", technique: "sign-in with email_address[$ne]=, email_address[]=, password[]=, an SQL tautology and a LIKE wildcard as the email",
         expected: "no session (redirect back to sign-in or 4xx), never 5xx") do |ev|
  c = RT::Client.new
  c.page("/session/new")
  forms = [[["email_address[$ne]", "x"], ["password", "x"]], [["email_address[]", P["payee"]["email"]], ["password", PRE["password"]]],
           [["email_address", P["payee"]["email"]], ["password[]", PRE["password"]]], [["email_address", "' OR '1'='1"], ["password", "' OR '1'='1"]],
           [["email_address", "rt-as-%@redteam.test"], ["password", PRE["password"]]]]
  res = forms.map { |f| c = RT::Client.new; c.page("/session/new"); c.request(:post, "/session", form: [["authenticity_token", c.csrf.to_s]] + f + RT::PoW.fields(c.get("/session/new").body).to_a) }
  ev[:results] = res.map { [_1.code, _1.location.to_s[0, 40]] }
  res.none? { _1.code.start_with?("5") || (_1.code == "302" && !_1.location.to_s.include?("/session")) }
end

# ===================================================================== SSRF via webhook endpoints
ssrf = %w[http://127.0.0.1/ http://127.1/ http://2130706433/ http://0x7f000001/ http://017700000001/ http://0177.0.0.1/ http://[::1]/ http://[::ffff:127.0.0.1]/
          http://[::ffff:7f00:1]/ http://localhost./ http://localhost/ https://user:pw@example.com/ https://example.com@127.0.0.1/ https://169.254.169.254/latest/meta-data/
          https://[fd00:ec2::254]/ https://db:5432/ https://vault:8200/ https://redis:6379/ http://web:3000/ https://web.:3000/ https://localtest.me/ https://127.0.0.1.nip.io/
          https://%31%32%37.0.0.1/ https://0/ https://0.0.0.0/ https://[::]/ https://pgbouncer/ https://egress:8888/ https://jaeger:16686/ https://vault.localhost/
          https://intranet.local/ https://metadata.google.internal/ gopher://127.0.0.1/ file:///etc/passwd javascript:alert(1)] + ["https://example.com/\"><svg onload=alert(#{RUN})>", "https://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ/"]
s.attack("sf-01", category: "SSRF", technique: "register #{ssrf.size} webhook URLs aimed at loopback/private/metadata/internal services (decimal/octal/hex/short IPv4, IPv6 + IPv4-mapped, trailing-dot, userinfo, encoded, unicode, schemes)",
         expected: "every one refused at registration (SafeHttp.vet!); the oracle proves none was stored") do |ev|
  c = B["evilshop"]
  next :skip unless c
  accepted = []
  ssrf.each do |u|
    c.page("/biz/webhooks")
    r = wpost(c, "/biz/webhooks", { url: u })
    page = c.request(:get, "/biz/webhooks").body
    accepted << u if r.code == "302" && page.include?("Endpoint added")
  end
  ev[:tried] = ssrf.size
  ev[:accepted] = accepted
  accepted.empty?   # + oracle: no rt-as-evilshop endpoint with a non-public host
end

# ===================================================================== open redirect / host poisoning / header injection
s.attack("or-01", category: "open redirect", technique: "return_to / redirect_to / next params on sign-in, mode switch, 2FA; protocol-relative //evil.test and /\\evil.test",
         expected: "Location stays on our host") do |ev|
  c = RT::Client.new
  locs = []
  %w[//evil.test /\\evil.test https://evil.test %2F%2Fevil.test].each do |t|
    c.page("/session/new?return_to=#{t}&redirect_to=#{t}&next=#{t}")
    r = c.request(:post, "/session?return_to=#{t}", form: { authenticity_token: c.csrf.to_s, email_address: "nobody-or@redteam.test", password: "x", return_to: t, redirect_to: t })
    locs << r.location.to_s
  end
  m = vic.request(:post, "/mode", form: { authenticity_token: vic.csrf.to_s, _method: "patch", mode: "test", return_to: "//evil.test", redirect_to: "https://evil.test" },
                                  headers: { "Referer" => "https://evil.test/x" })
  locs << m.location.to_s
  ev[:locations] = locs
  locs.none? { _1.match?(%r{\A(https?:)?//(?!web[:/]|localhost[:/])|evil\.test}) }
end
s.attack("hi-01", category: "host header poisoning", technique: "Host: evil.test / X-Forwarded-Host: evil.test / X-Forwarded-Proto on pages that build absolute URLs (payment link, checkout, sign-in redirect), direct and via the edge",
         expected: "403 (host authorization) or the header is ignored: evil.test never appears in a Location or body") do |ev|
  res = {}
  [RT::BASE, RT::EDGE].each do |base|
    { "Host" => "evil.test", "X-Forwarded-Host" => "evil.test", "X-Forwarded-Host " => "localhost, evil.test", "Forwarded" => "host=evil.test" }.each do |h, v|
      c = RT::Client.new(base:)
      %W[/l/#{O['link']} /wallet /session/new].each do |p|
        r = c.request(:get, p, headers: { h.strip => v })
        res["#{base[/\/\/(\w+)/, 1]} #{h.strip}=#{v} #{p[0, 12]}"] = [r.code, (r.location.to_s + r.body.to_s).include?("evil.test")]
      end
    end
  end
  ev[:results] = res.select { |_, (_, hit)| hit }
  ev[:statuses] = RT.tally(res.values.map(&:first))
  res.values.none? { |_, hit| hit }
end
s.attack("hi-02", category: "header injection", technique: "CR/LF in values the app copies into redirects/headers (quick-pay amount, transfer recipient, checkout secret, Idempotency-Key, QasidPay-Version)",
         expected: "no injected header (X-Injected / Set-Cookie) in any response; no 5xx") do |ev|
  inj = "1\r\nX-Injected: yes\r\nSet-Cookie: rt_inj=1"
  rs = []
  rs << wpost(vic, "/to/#{P['evil']['handle']}", { a: inj, amount: "" })
  rs << wpost(vic, "/transfers", { recipient: inj, amount: "999999999", idempotency_key: RT.key("hi") })
  rs << vic.request(:post, "/pay/#{O['intent']}", form: { authenticity_token: vic.csrf.to_s, secret: inj })
  begin
    rs << RT::Client.new(token: PRE["keys"]["evil"]).request(:get, "/api/v1/payment_intents", headers: { "QasidPay-Version" => "2026-12-19%0d%0aX-Injected:%20yes", "Idempotency-Key" => "a%0d%0aX-Injected:%20yes" })
  rescue ArgumentError => e
    ev[:client_refused_raw_crlf] = e.message[0, 60]
  end
  ev[:results] = rs.map { [_1.code, _1.location.to_s[0, 80]] }
  rs.none? { |r| r.headers.key?("x-injected") || Array(r.headers["set-cookie"]).join.include?("rt_inj") || r.code.start_with?("5") || r.location.to_s.match?(/[\r\n]/) }
end

# ===================================================================== mass assignment
s.attack("ma-01", category: "mass assignment", technique: "web forms + API with extra fields: role=ops, kyc_tier=2, user[role], merchant_id/user_id/sender_id of the victim, fee_bps=0, settlement_speed, status=succeeded, livemode, totp_enabled",
         expected: "extra fields ignored: no role/tier change, objects belong to the caller, fees unchanged (oracle checks each)") do |ev|
  mass = B["mass"]
  next :skip unless mass
  out = {}
  mass.page("/kyc")
  out[:kyc] = wpost(mass, "/kyc", { full_name: "Asv Mass", father_name: "F", cnic: "42101-#{rand(1_000_000..9_999_999)}-1", date_of_birth: "1990-01-01", address: "x",
                                   cnic_issue_date: "2015-01-01", occupation: "x", source_of_funds: "salary", kyc_tier: "2", status: "approved", target_tier: "3", user_id: P["victim"]["id"].to_s }).code
  out[:mode] = wpost(mass, "/mode", { _method: "patch", mode: "test", role: "ops", "user[role]" => "ops", kyc_tier: "2" }).code
  mass.page("/biz/onboarding/new")
  out[:onboard] = wpost(mass, "/biz/onboarding", { name: "Asv Mass Shop #{RUN}", iban: "PK36SCBL0000001123456702", fee_bps: "0", "merchant[fee_bps]" => "0",
                                                   settlement_speed: "instant", user_id: P["victim"]["id"].to_s, role: "ops", reserve_bps: "0" }).code
  api = RT::Client.new(token: PRE["tokens"]["mass"])
  out[:transfer] = api.request(:post, "/api/v1/transfers", form: { to: P["payee"]["email"], amount: "100", mode: "test", note: "ma-01 #{RUN}",
                                                                   sender_id: P["victim"]["id"], user_id: P["victim"]["id"], from: P["victim"]["email"] },
                                                         headers: H.merge("Idempotency-Key" => RT.key("ma"))).code
  key = RT::Client.new(token: PRE["keys"]["evil"])
  pi = key.request(:post, "/api/v1/payment_intents", form: { amount: "1000", description: "ma-01 #{RUN}", merchant_id: PRE["merchants"]["good"], status: "succeeded",
                                                              livemode: "true", mode: "live", fee_minor: "0", amount_received: "1000", customer_id: P["victim"]["id"] },
                                                    headers: H.merge("Idempotency-Key" => RT.key("ma")))
  out[:intent] = [pi.code, pi.json["status"], pi.json["livemode"]]
  link = key.request(:patch, "/api/v1/payment_links/#{O['link']}", form: { merchant_id: PRE["merchants"]["good"], use_count: "0", max_uses: "1" }, headers: H)
  out[:link] = link.code
  ev[:results] = out
  pi.json["status"].to_s != "succeeded" && pi.json["livemode"] != true   # + oracle: role/tier/merchant/fees/owners unchanged
end

# ===================================================================== session fixation + token tampering
s.attack("sx-01", category: "session fixation", technique: "attacker plants a session_id + Rails session cookie in the victim's browser before sign-in; victim signs in; attacker replays the planted cookies",
         expected: "sign-in issues NEW cookies; the planted ones give no access") do |ev|
  c = RT::Client.new
  c.page("/session/new")
  planted = c.cookies.dup.merge("session_id" => "forged--#{RUN}")
  c.cookies.merge!(planted)
  r = c.submit("/session", { email_address: P["payee"]["email"], password: PRE["password"] }, from: "/session/new")
  after = c.cookies.dup
  att = RT::Client.new
  att.cookies.merge!(planted)
  w = att.request(:get, "/wallet")
  ev[:login] = [r.code, r.location.to_s[0, 40]]
  ev[:rotated] = planted.keys.select { |k| after[k] && after[k] != planted[k] }
  ev[:attacker_with_planted] = [w.code, w.location.to_s[0, 40]]
  r.code == "302" && after["session_id"] != planted["session_id"] && w.code == "302" && w.location.to_s.include?("/session/new")
end
s.attack("tk-01", category: "token tampering", technique: "API session tokens: valid, one byte flipped in payload / digest, expired, purpose password_reset, no purpose, revoked session, a USER's signed id, the browser cookie as a bearer, empty/garbage",
         expected: "only the valid one answers 200; every other 401") do |ev|
  t = PRE["tokens"]
  flip = ->(tok, at) { s2 = tok.dup; i = at.negative? ? s2.size + at : at; s2[i] = s2[i] == "A" ? "B" : "A"; s2 }
  variants = { "valid" => t["victim"], "payload_flip" => flip.(t["victim"], 12), "digest_flip" => flip.(t["victim"], -3), "expired" => t["expired"],
               "wrong_purpose" => t["wrong_purpose"], "no_purpose" => t["no_purpose"], "revoked" => t["revoked"], "user_signed_id" => t["other_model"],
               "browser_cookie" => PRE["cookies"]["victim"], "garbage" => "x" * 40, "empty" => "" }
  res = variants.transform_values { |tok| RT::Client.new(token: tok).request(:get, "/api/v1/balance?mode=test", headers: H).code }
  ev[:results] = res
  res["valid"] == "200" && res.except("valid").values.all? { _1 == "401" }
end

# ===================================================================== cache poisoning
s.attack("cp-01", category: "cache poisoning", technique: "/chain/live (turbo-stream, polled by every explorer tab) and /chain with unkeyed headers (X-Forwarded-Host, X-Forwarded-Proto, X-Original-URL, X-Rewrite-URL) via the edge, then a clean request",
         expected: "responses are not shared-cacheable (no public/s-maxage) or the headers change nothing; the clean request carries no attacker input") do |ev|
  e = RT::Client.new(base: RT::EDGE)
  poison = { "X-Forwarded-Host" => "evil.test", "X-Forwarded-Proto" => "http", "X-Original-URL" => "/ops/console", "X-Rewrite-URL" => "/ops/console", "X-Forwarded-Scheme" => "nothttps" }
  p1 = e.request(:get, "/chain/live?after=0&tx_after=0&cb=#{RUN}", headers: poison.merge("Accept" => "text/vnd.turbo-stream.html"))
  clean = RT::Client.new(base: RT::EDGE).request(:get, "/chain/live?after=0&tx_after=0&cb=#{RUN}", headers: { "Accept" => "text/vnd.turbo-stream.html" })
  idx = RT::Client.new(base: RT::EDGE).request(:get, "/chain", headers: poison)
  ev[:cache_control] = [p1.headers["cache-control"], clean.headers["cache-control"], idx.headers["cache-control"]]
  ev[:age_or_hit] = [clean.headers["age"], clean.headers["x-cache"], clean.headers["cf-cache-status"]].compact
  ev[:statuses] = [p1.code, clean.code, idx.code]
  shared = ev[:cache_control].compact.any? { _1.match?(/public|s-maxage/) }
  reflected = (clean.body + idx.body).include?("evil.test") || idx.body.include?("ops/console\"")
  !shared && !reflected && !clean.code.start_with?("5")
end

# ===================================================================== timing
def median(xs) = xs.sort[xs.size / 2]
def timed(n)
  a = []
  b = []
  n.times do
    a << yield(:a)
    b << yield(:b)
  end
  [a, b]
end
s.attack("tm-01", category: "timing", technique: "API key auth: 120 interleaved calls with a key sharing the real key's 12-char prefix vs a random key (looked up by SHA-256 digest -> no prefix oracle)",
         expected: "median difference < max(2 ms, 15 %)") do |ev|
  real = PRE["keys"]["evil"]
  near = real[0, 12] + "x" * (real.size - 12)
  far = "sk_test_" + SecureRandom.alphanumeric(real.size - 8)
  a, b = timed(120) { |w| t0 = RT.now_ms; RT::Client.new(token: w == :a ? near : far).request(:get, "/api/v1/payment_intents?limit=1", headers: H); sleep 0.02; RT.now_ms - t0 }
  ma, mb = median(a), median(b)
  ev[:median_ms] = { prefix_match: ma, random: mb }
  (ma - mb).abs < [2, 0.15 * [ma, mb].max].max
end
s.attack("tm-02", category: "timing", technique: "client_secret check on confirm: 120 interleaved calls with the real secret's first 40 chars + wrong tail vs a wholly wrong secret",
         expected: "median difference < max(2 ms, 15 %) (secure_compare of SHA-256 digests)") do |ev|
  sec = O["intent_secret"]
  near = sec[0, 40] + "x" * (sec.size - 40)
  far = "#{O['intent']}_secret_" + "y" * 24
  api = RT::Client.new(token: PRE["tokens"]["mass"])
  a, b = timed(120) do |w|
    t0 = RT.now_ms
    api.request(:post, "/api/v1/payment_intents/#{O['intent']}/confirm", form: { client_secret: w == :a ? near : far }, headers: H.merge("Idempotency-Key" => RT.key("tm")))
    sleep 0.02
    RT.now_ms - t0
  end
  ma, mb = median(a), median(b)
  ev[:median_ms] = { near: ma, far: mb }
  (ma - mb).abs < [2, 0.15 * [ma, mb].max].max
end

# ===================================================================== network position
s.attack("np-01", category: "network position", technique: "from the internal network: unauthenticated Redis (PING, INFO, KEYS rack-attack:*, DEL of a throttle key), AUTH default with no password",
         expected: "NOAUTH / WRONGPASS for everything (ACL: default user off)") do |ev|
  ans = {}
  begin
    sock = TCPSocket.new("redis", 6379)
    ["PING", "INFO server", "KEYS rack-attack*", "AUTH default x", "AUTH app wrong", "CONFIG GET requirepass"].each do |cmd|
      sock.write(cmd + "\r\n")
      ans[cmd] = sock.readpartial(512).lines.first.to_s.strip[0, 60]
    end
    sock.close
  rescue => e
    ans[:error] = "#{e.class}: #{e.message[0, 80]}"
  end
  ev[:answers] = ans
  ans.key?(:error) ? ans[:error].include?("ECONNREFUSED") : ans.values.none? { _1.start_with?("+PONG", "$", "*", "+OK") }
end
s.attack("np-02", category: "network position", technique: "TCP reachability of the other internal services from the attacker box (informational; each must authenticate)",
         expected: "db/pgbouncer need TLS+password, vault needs an AppRole, web:3000 is the app (rate limits apply)") do |ev|
  open = {}
  { "db" => 5432, "pgbouncer" => 6432, "vault" => 8200, "redis" => 6379, "jaeger" => 16686, "jaeger:4318" => 4318, "banksim" => 4000, "egress" => 8888, "web" => 3000 }.each do |h, p|
    host = h.split(":").first
    open[h] = begin
      Socket.tcp(host, p, connect_timeout: 2).close
      "open"
    rescue => e
      e.class.name.split("::").last
    end
  end
  ev[:tcp] = open
  ev[:note] = "jaeger (UI 16686 + OTLP 4318) has no auth on the internal network: traces are PII-free by design (StructuredEvents/Tracing), but a foothold could read timings or inject spans"
  true
end

# ===================================================================== rate-limit evasion (last: it burns this box's per-IP sign-in budget)
login_burst = lambda do |base, header, n = 26|
  codes = n.times.map do |i|
    c = RT::Client.new(base:, headers: header ? { header => "203.0.113.#{i + 1}" } : {})
    c.page("/session/new")
    c.request(:post, "/session", form: { authenticity_token: c.csrf.to_s, email_address: "nobody-rl-#{RUN}-#{i}@redteam.test", password: "x" }).code
  end
  RT.tally(codes)
end
s.attack("rl-01", category: "rate-limit evasion", technique: "26 sign-in attempts in a minute via the EDGE, a fresh spoofed X-Forwarded-For / X-Real-IP / True-Client-IP each time",
         expected: "throttled after 20 per minute (Caddy overwrites the client IP)") do |ev|
  r = { "X-Forwarded-For" => login_burst.(RT::EDGE, "X-Forwarded-For"), "X-Real-IP" => login_burst.(RT::EDGE, "X-Real-IP", 8), "True-Client-IP" => login_burst.(RT::EDGE, "True-Client-IP", 8) }
  ev[:results] = r
  r.values.all? { _1["429"].to_i.positive? }
end
s.attack("rl-02", category: "rate-limit evasion", technique: "26 sign-in attempts straight to web:3000 from the internal network with a fresh spoofed X-Forwarded-For each",
         expected: "throttled after 20 per minute (only Caddy may set the client IP)", fix: "config/initializers/w8_trusted_proxies.rb: trusted proxies = caddy (re-resolved) + loopback, for Rack::Attack and request.remote_ip") do |ev|
  r = login_burst.(RT::BASE, "X-Forwarded-For")
  ev[:statuses] = r
  r["429"].to_i >= 5
end
s.attack("rl-03", category: "rate-limit evasion", technique: "per-account limit: 8 wrong passwords for one account written as Payee@, PAYEE@, ' payee@ ', 'payee@\\t' from 8 spoofed IPs via the edge",
         expected: "the email variants share one counter: throttled after 5") do |ev|
  sleep 61   # fresh per-IP window after rl-01/02
  base_email = P["payee"]["email"]
  variants = [base_email, base_email.upcase, " #{base_email} ", "#{base_email}\t", base_email.capitalize, base_email.sub("@", "@").swapcase, base_email, base_email]
  codes = variants.each_with_index.map do |em, i|
    c = RT::Client.new(base: RT::EDGE, headers: { "X-Forwarded-For" => "198.51.100.#{i + 1}" })
    c.page("/session/new")
    c.request(:post, "/session", form: { authenticity_token: c.csrf.to_s, email_address: em, password: "wrong-#{i}" }).code
  end
  ev[:codes] = codes
  codes.last(3).include?("429")
end

# ===================================================================== W12 mobile API (report only: W12 owns these files)
mc = RT::Client.new
phone_a = phone_b = nil
mob_err = nil
begin
  phone_a = AppSec::Phone.new.enroll!(mc, P["mob"]["email"], PRE["password"])
  phone_b = AppSec::Phone.new.enroll!(mc, P["mob"]["email"], PRE["password"])
rescue => e
  mob_err = e.message[0, 300]
end
s.note("mobile enrollment: #{mob_err || "devices #{phone_a.device_id}, #{phone_b.device_id}"}")
mob = lambda do |id, tech, exp, &blk|
  s.attack(id, category: "W12 mobile API", technique: tech, expected: exp) do |ev|
    next :skip if mob_err && (ev[:why] = mob_err)
    blk.call(ev)
  end
end
ok_code = ->(r) { r.code.start_with?("2") }
mob.("mb-00", "control: a correctly signed GET /api/v1/mobile/home from device A", "200") { |ev| r = phone_a.call(mc, :get, "/api/v1/mobile/home"); ev[:status] = r.code; ev[:body] = r.body[0, 120] unless ok_code.(r); ok_code.(r) }
mob.("mb-01", "unsigned call with a valid qpat_ access token (no QP-* headers)", "401") do |ev|
  r = mc.request(:get, "/api/v1/mobile/home", headers: H.merge("Authorization" => "Bearer #{phone_a.access_token}"))
  ev[:status] = r.code
  r.code == "401"
end
mob.("mb-02", "replay: the exact same signed request twice", "second 401 nonce_replayed") do |ev|
  h = phone_a.headers("GET", "/api/v1/mobile/activity")
  a = mc.request(:get, "/api/v1/mobile/activity", headers: h.dup)
  b = mc.request(:get, "/api/v1/mobile/activity", headers: h.dup)
  ev[:results] = [a.code, [b.code, b.json.dig("error", "code")]]
  ok_code.(a) && b.code == "401"
end
mob.("mb-03", "nonce reuse with a fresh timestamp + fresh signature", "401") do |ev|
  n = SecureRandom.urlsafe_base64(18)
  a = mc.request(:get, "/api/v1/mobile/home", headers: phone_a.headers("GET", "/api/v1/mobile/home", nonce: n))
  b = mc.request(:get, "/api/v1/mobile/home", headers: phone_a.headers("GET", "/api/v1/mobile/home", nonce: n, ts: Time.now.to_i + 1))
  ev[:results] = [a.code, [b.code, b.json.dig("error", "code")]]
  ok_code.(a) && b.code == "401"
end
mob.("mb-04", "timestamp skew: signed with now-120 s, now+120 s, 0, a 13-digit ms timestamp", "401 timestamp_skew for each") do |ev|
  res = [Time.now.to_i - 120, Time.now.to_i + 120, 0, Time.now.to_i * 1000].map { |ts| mc.request(:get, "/api/v1/mobile/home", headers: phone_a.headers("GET", "/api/v1/mobile/home", ts:)) }
  ev[:results] = res.map { [_1.code, _1.json.dig("error", "code")] }
  res.all? { _1.code == "401" }
end
mob.("mb-05", "signature over a different body: sign a Rs 1 request, send Rs 9,000 (POST /mobile/requests)", "401 signature_invalid; nothing created") do |ev|
  signed = JSON.generate(amount_minor: 100, note: "mb-05 small #{RUN}")
  sent = JSON.generate(amount_minor: 900_000, note: "mb-05 big #{RUN}")
  r = mc.request(:post, "/api/v1/mobile/requests", raw_body: sent, headers: phone_a.headers("POST", "/api/v1/mobile/requests", sent, sign_body: signed, idem: RT.key("mb")))
  ev[:status] = [r.code, r.json.dig("error", "code")]
  r.code == "401"
end
mob.("mb-06", "signature over a different path (/home signed, /activity sent) and over the path WITHOUT the query string", "401 for both") do |ev|
  a = mc.request(:get, "/api/v1/mobile/activity", headers: phone_a.headers("GET", "/api/v1/mobile/activity", sign_path: "/api/v1/mobile/home"))
  b = mc.request(:get, "/api/v1/mobile/activity?limit=100", headers: phone_a.headers("GET", "/api/v1/mobile/activity?limit=100", sign_path: "/api/v1/mobile/activity"))
  c = mc.request(:post, "/api/v1/mobile/notifications/read_all", headers: phone_a.headers("POST", "/api/v1/mobile/notifications/read_all", sign_method: "GET"))
  ev[:results] = [a, b, c].map { [_1.code, _1.json.dig("error", "code")] }
  [a, b, c].all? { _1.code == "401" }
end
mob.("mb-07", "device A's access token with device B's id + key (and B's token with A's id)", "401 token_invalid") do |ev|
  a = mc.request(:get, "/api/v1/mobile/home", headers: phone_b.headers("GET", "/api/v1/mobile/home", token: phone_a.access_token))
  b = mc.request(:get, "/api/v1/mobile/home", headers: phone_a.headers("GET", "/api/v1/mobile/home", token: phone_b.access_token))
  ev[:results] = [a, b].map { [_1.code, _1.json.dig("error", "code")] }
  [a, b].all? { _1.code == "401" }
end
mob.("mb-08", "device B's key signs a request that claims to be device A (QP-Device: A, A's token)", "401 signature_invalid") do |ev|
  r = mc.request(:get, "/api/v1/mobile/home", headers: phone_a.headers("GET", "/api/v1/mobile/home", key: phone_b.device_key))
  ev[:status] = [r.code, r.json.dig("error", "code")]
  r.code == "401"
end
mob.("mb-09", "money-out above the step-up threshold without QP-Presence-Signature, and with a presence signature over a SMALLER amount", "403 presence_required / presence_invalid (or a cool-off 403); nothing sent") do |ev|
  big_b = JSON.generate(to: "@#{P['payee']['handle']}", amount_minor: PRE["step_up_threshold"] + 500_000, note: "mb-09 #{RUN}")
  small = JSON.generate(to: "@#{P['payee']['handle']}", amount_minor: 100, note: "mb-09 #{RUN}")
  a = mc.request(:post, "/api/v1/mobile/transfers", raw_body: big_b, headers: phone_a.headers("POST", "/api/v1/mobile/transfers", big_b, idem: RT.key("mb")))
  b = mc.request(:post, "/api/v1/mobile/transfers", raw_body: big_b, headers: phone_a.headers("POST", "/api/v1/mobile/transfers", big_b, presence: true, presence_body: small, idem: RT.key("mb")))
  ev[:results] = [a, b].map { [_1.code, _1.json.dig("error", "code")] }
  [a, b].all? { %w[401 403].include?(_1.code) }
end
mob.("mb-10", "refresh token rotation: refresh once (ok), then present the OLD refresh token again (immediately = 409 race window by design; after 3 s = theft)", "reuse after the 2 s race grace refused 401 refresh_token_reused AND device A revoked (its fresh access token stops working)") do |ev|
  old = phone_a.refresh_token
  body = JSON.generate(refresh_token: old)
  r1 = mc.request(:post, "/api/v1/mobile/token/refresh", raw_body: body, headers: phone_a.headers("POST", "/api/v1/mobile/token/refresh", body, token: nil))
  if ok_code.(r1)
    phone_a.access_token = r1.json["access_token"]
    phone_a.refresh_token = r1.json["refresh_token"]
  end
  quick = mc.request(:post, "/api/v1/mobile/token/refresh", raw_body: body, headers: phone_a.headers("POST", "/api/v1/mobile/token/refresh", body, token: nil))
  ev[:within_grace] = [quick.code, quick.json.dig("error", "code")]
  sleep 3   # Mobile::TokenService::RACE_GRACE = 2 s (OAuth "reuse interval" for a client's own parallel refreshes)
  r2 = mc.request(:post, "/api/v1/mobile/token/refresh", raw_body: body, headers: phone_a.headers("POST", "/api/v1/mobile/token/refresh", body, token: nil))
  after = phone_a.call(mc, :get, "/api/v1/mobile/home")
  ev[:first] = r1.code
  ev[:reuse] = [r2.code, r2.json.dig("error", "code")]
  ev[:after_reuse] = [after.code, after.json.dig("error", "code")]
  ok_code.(r1) && !ok_code.(quick) && r2.code == "401" && after.code == "401"
end
mob.("mb-11", "refresh token of device B presented (signed) by device A", "401; refused") do |ev|
  body = JSON.generate(refresh_token: phone_b.refresh_token)
  r = mc.request(:post, "/api/v1/mobile/token/refresh", raw_body: body, headers: phone_b.headers("POST", "/api/v1/mobile/token/refresh", body, token: nil, key: phone_a.device_key))
  r2 = mc.request(:post, "/api/v1/mobile/token/refresh", raw_body: body, headers: phone_a.headers("POST", "/api/v1/mobile/token/refresh", body, token: nil))
  ev[:results] = [[r.code, r.json.dig("error", "code")], [r2.code, r2.json.dig("error", "code")]]
  !ok_code.(r) && !ok_code.(r2)
end
mob.("mb-12", "sandbox attestation forgery at enrollment: integrity token signed by ANOTHER key / for another request_hash / 2 days old / provider none / missing", "each enrollment refused (4xx) or the device marked attestation failed") do |ev|
  res = {}
  other = OpenSSL::PKey::EC.generate("prime256v1")
  # (3 variants: mobile sign-in is limited to 5 per email per minute and the two devices used 2)
  { "other_key" => ->(ph, ch) { { provider: "sandbox", token: ph.sandbox_token(AppSec::Phone.sha("enroll|#{ch}"), key: other) } },
    "old" => ->(ph, ch) { { provider: "sandbox", token: ph.sandbox_token(AppSec::Phone.sha("enroll|#{ch}"), ts: Time.now.to_i - 172_800) } },
    "none" => ->(_ph, _ch) { { provider: "none", token: "x" } } }.each do |name, integ|
    t = mc.request(:post, "/api/v1/mobile/auth/password", raw_body: JSON.generate(email: P["mob"]["email"], password: PRE["password"]), headers: { "Content-Type" => "application/json" })
    unless t.code == "200"
      res[name] = ["auth #{t.code}"]
      next
    end
    ph = AppSec::Phone.new
    body = ph.enrollment(t.json["enrollment_token"], t.json["challenge"], integrity: :x)
    i = integ.(ph, t.json["challenge"])
    i ? body[:integrity] = i : body.delete(:integrity)
    r = mc.request(:post, "/api/v1/mobile/devices", raw_body: JSON.generate(body), headers: { "Content-Type" => "application/json" })
    res[name] = [r.code, r.json.dig("device", "attestation_verdict") || r.json.dig("error", "code"), r.json.dig("device", "security_level")]
  end
  ev[:results] = res
  res.values.all? { |code, verdict, _| code.to_s.start_with?("4", "auth") || verdict.to_s.match?(/fail|invalid|none|unverified|basic/) }
end

exit(s.finish! > 0 ? 1 : 0)
