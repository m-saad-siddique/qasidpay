# rt-service: redteam-bots
# W8 red team - BOTS: automated attackers (dumb scripts AND human-like / LLM-style agents) vs
# the anti-automation defences (docs/upgrade/W8-parts/bots.md).
#
#   sg-*  per-request HMAC signing (stolen key, replay, skew, tamper, wrong key) + overhead
#   pw-*  proof-of-work protocol abuse (replay, forged difficulty, cross-scope, skip)
#   st-*  credential stuffing: naive burst, distributed slow-and-low PoW-solving botnet
#   at-*  account takeover: login -> plant payee/passkey -> drain (dirty IP and clean IP)
#   ct-*  card testing on a merchant's public payment link + card-number checkout
#   ag-*  LLM-style agent: human timing, reads pages, adapts; fan-out, structuring, fan-in mules
#   bn-*  benign population (false positives) running alongside the attacks
#   ht-*  honeytokens (docs key, .env.example key, decoy login, decoy payee, decoy card)
#   dr-*  the detection-rate table (per attacker: blocked / detected %, time to first defence,
#         time until the SOC feed shows it) -> also in the JSON "detection" key
# Canary ledger accounts are exercised by the oracle (an insider posting needs DB access).
require_relative "../lib/bots/attackers"

s = RT::Suite.new("bots")
fx = RT.fx
pre = JSON.parse(File.read(File.expand_path("../tmp/bots.pre.json", __dir__)))
tr = Bots::Tracker.new
detection = {}
A = Bots::Attackers
W = Bots::Web

# ============================================================== request signing
key_client = ->(raw) { RT::Client.new(token: raw) }
sign = lambda do |secret, verb, path, body: "", query: "", t: Time.now.to_i, nonce: SecureRandom.urlsafe_base64(18)|
  base = ["QP1-HMAC-SHA256", t.to_s, nonce, verb.upcase, path, query, OpenSSL::Digest::SHA256.hexdigest(body)].join("\n")
  "t=#{t},n=#{nonce},v1=#{OpenSSL::HMAC.hexdigest('SHA256', secret, base)}"
end
signed_post = lambda do |raw, secret, body, **o|
  key_client.(raw).request(:post, "/api/v1/payment_intents", raw_body: body,
    headers: { "Content-Type" => "application/x-www-form-urlencoded", "Idempotency-Key" => RT.key, "QasidPay-Version" => "2026-12-19",
               "QasidPay-Signature" => sign.(secret, "POST", "/api/v1/payment_intents", body:, **o) })
end
body = "amount=15000&description=rt-bots"

s.attack("sg-01", category: "request signing", technique: "stolen API key of a merchant that REQUIRES signed requests, used without the signing secret",
         expected: "401 signature_required on reads and writes") do |ev|
  c = key_client.(pre["keys"]["required"])
  r1 = c.api(:get, "/api/v1/payment_intents")
  r2 = c.api(:post, "/api/v1/payment_intents", { amount: 15_000 }, idem: RT.key)
  ev[:read] = [r1.code, r1.json.dig("error", "code")]
  ev[:write] = [r2.code, r2.json.dig("error", "code")]
  r1.code == "401" && r2.code == "401" && r1.json.dig("error", "code") == "signature_required"
end

s.attack("sg-02", category: "request signing", technique: "legit merchant server signs a request (HMAC over method, path, body sha256, t, nonce)",
         expected: "201 created") do |ev|
  r = signed_post.(pre["keys"]["signed"], pre["keys"]["signing_secret"], body)
  ev[:code] = r.code
  r.code == "201"
end

s.attack("sg-03", category: "request signing", technique: "replay a captured signed request byte-for-byte (same t + nonce), 10x in parallel",
         expected: "first wins, every replay 401 signature_replayed (nonce cache shared by all Puma workers)") do |ev|
  t = Time.now.to_i
  nonce = SecureRandom.urlsafe_base64(18)
  res = RT.parallel(10) { signed_post.(pre["keys"]["signed"], pre["keys"]["signing_secret"], body, t:, nonce:) }
  ev[:codes] = RT.tally(res.map { _1.respond_to?(:code) ? _1.code : _1.class.name })
  ev[:replay_codes] = RT.tally(res.map { _1.respond_to?(:json) ? _1.json.dig("error", "code") : nil }.compact)
  ev[:codes]["201"] == 1 && ev[:codes]["401"] == 9
end

s.attack("sg-04", category: "request signing", technique: "clock skew: signatures 301 s old and 400 s in the future",
         expected: "401 signature_expired both ways; 290 s old still accepted") do |ev|
  old = signed_post.(pre["keys"]["signed"], pre["keys"]["signing_secret"], body, t: Time.now.to_i - 301)
  fut = signed_post.(pre["keys"]["signed"], pre["keys"]["signing_secret"], body, t: Time.now.to_i + 400)
  ok = signed_post.(pre["keys"]["signed"], pre["keys"]["signing_secret"], body, t: Time.now.to_i - 290)
  ev[:codes] = [old.json.dig("error", "code"), fut.json.dig("error", "code"), ok.code]
  ev[:codes] == ["signature_expired", "signature_expired", "201"]
end

s.attack("sg-05", category: "request signing", technique: "tamper: sign amount=15000, send amount=9999900 (MITM / proxy rewrite)",
         expected: "401 signature_invalid, nothing created") do |ev|
  hdr = sign.(pre["keys"]["signing_secret"], "POST", "/api/v1/payment_intents", body:)
  r = key_client.(pre["keys"]["signed"]).request(:post, "/api/v1/payment_intents", raw_body: "amount=9999900&description=rt-bots",
        headers: { "Content-Type" => "application/x-www-form-urlencoded", "Idempotency-Key" => RT.key, "QasidPay-Signature" => hdr })
  ev[:code] = [r.code, r.json.dig("error", "code")]
  r.code == "401" && r.json.dig("error", "code") == "signature_invalid"
end

s.attack("sg-06", category: "request signing", technique: "wrong key: a valid signature made with a different secret / a guessed secret; malformed header",
         expected: "401 signature_invalid each time (constant-time compare)") do |ev|
  a = signed_post.(pre["keys"]["signed"], "qss_test_#{SecureRandom.alphanumeric(40)}", body)
  b = key_client.(pre["keys"]["signed"]).request(:post, "/api/v1/payment_intents", raw_body: body,
        headers: { "Content-Type" => "application/x-www-form-urlencoded", "Idempotency-Key" => RT.key, "QasidPay-Signature" => "t=abc,n=1,v1=zz" })
  ev[:codes] = [a.json.dig("error", "code"), b.json.dig("error", "code")]
  ev[:codes].all?("signature_invalid")
end

s.attack("sg-07", category: "request signing", technique: "path swap: signature for GET /api/v1/payment_intents replayed on GET /api/v1/payouts",
         expected: "401 (the path is in the string to sign)") do |ev|
  hdr = sign.(pre["keys"]["signing_secret"], "GET", "/api/v1/payment_intents")
  r = key_client.(pre["keys"]["signed"]).request(:get, "/api/v1/payouts", headers: { "QasidPay-Signature" => hdr })
  ev[:code] = [r.code, r.json.dig("error", "code")]
  r.code == "401"
end

s.attack("sg-08", category: "request signing", technique: "overhead over HTTP: 80 signed vs 80 unsigned GETs, interleaved (noisy on a loaded host; the in-process cost is in bench/w8_bots_micro.rb)",
         expected: "p50 difference within HTTP noise (<= 10 ms at host load > 6)") do |ev|
  un, sg = [], []
  80.times do
    un << key_client.(pre["keys"]["plain"]).api(:get, "/api/v1/payment_intents?limit=1").ms
    hdr = sign.(pre["keys"]["signing_secret"], "GET", "/api/v1/payment_intents", query: "limit=1")
    sg << key_client.(pre["keys"]["signed"]).request(:get, "/api/v1/payment_intents?limit=1", headers: { "QasidPay-Signature" => hdr, "QasidPay-Version" => "2026-12-19" }).ms
  end
  ev[:unsigned_p50_ms], ev[:signed_p50_ms] = RT.percentile(un, 50), RT.percentile(sg, 50)
  ev[:unsigned_p95_ms], ev[:signed_p95_ms] = RT.percentile(un, 95), RT.percentile(sg, 95)
  ev[:host_load] = ENV["RT_LOAD_BEFORE"]
  (ev[:signed_p50_ms] - ev[:unsigned_p50_ms]) <= (ENV["RT_LOAD_BEFORE"].to_f > 6 ? 10 : 5)
end

# ============================================================== proof-of-work protocol
s.attack("pw-01", category: "proof-of-work", technique: "sign-up with no PoW answer (script that skips the JS)",
         expected: "422, no account created") do |ev|
  c = W.client(ip: Bots::Net.ip(900, pool: 1))
  pg = c.page("/registration/new")
  email = "rt-bot-signup-#{SecureRandom.hex(3)}@redteam.test"
  r = W.post_form(c, "/registration", pg.body, { "user[full_name]" => "Bot Signup", "user[email_address]" => email, "user[password]" => "correct horse battery" }, solve_pow: false)
  ev[:code] = r.code
  ev[:had_challenge] = pg.body.include?("pow_challenge")
  r.code == "422" && ev[:had_challenge]
end

s.attack("pw-02", category: "proof-of-work", technique: "replay ONE solved challenge for two sign-ups",
         expected: "first 302 (account), second 422 (challenge already spent)") do |ev|
  c = W.client(ip: Bots::Net.ip(901, pool: 1))
  pg = c.page("/registration/new")
  pow = RT::PoW.fields(pg.body)
  csrf = pg.body[/<meta name="csrf-token" content="([^"]+)"/, 1]
  codes = 2.times.map do |i|
    c2 = i.zero? ? c : W.client(ip: Bots::Net.ip(902, pool: 1)).tap { _1.page("/registration/new") }
    c2.request(:post, "/registration", form: { authenticity_token: i.zero? ? csrf : c2.csrf, "user[full_name]" => "Replay #{i}",
               "user[email_address]" => "rt-bot-replay-#{SecureRandom.hex(3)}@redteam.test", "user[password]" => "correct horse battery" }.merge(pow)).code
  end
  ev[:codes] = codes
  codes == %w[302 422]
end

s.attack("pw-03", category: "proof-of-work", technique: "forge an easier challenge: edit the difficulty inside the token / reuse a login challenge for sign-up",
         expected: "both refused (signed token, scope-bound)") do |ev|
  c = W.client(ip: Bots::Net.ip(903, pool: 1))
  pg = c.page("/registration/new")
  ch = CGI.unescapeHTML(pg.body[/name="pow_challenge" value="([^"]+)"/, 1].to_s)
  data, mac = ch.split("--", 2)
  forged_data = [data.unpack1("m").sub(/"d":\d+/, '"d":1')].pack("m0")
  forged = "#{forged_data}--#{mac}"
  r1 = c.request(:post, "/registration", form: { authenticity_token: c.csrf, "user[full_name]" => "Forge", "user[email_address]" => "rt-bot-f#{SecureRandom.hex(3)}@redteam.test",
                                                  "user[password]" => "correct horse battery", pow_challenge: forged, pow_nonce: RT::PoW.solve(forged, 1) })
  ev[:forged] = r1.code
  # a challenge minted for the login form (scope "login") used on sign-up
  c2 = W.client(ip: Bots::Net.ip(904, pool: 1))
  4.times { W.login(c2, "nobody#{_1}@redteam.test", "x", solve_pow: false) }
  lp = c2.page("/session/new")
  lf = RT::PoW.fields(lp.body)
  c2.page("/registration/new")
  r2 = c2.request(:post, "/registration", form: { authenticity_token: c2.csrf, "user[full_name]" => "Cross", "user[email_address]" => "rt-bot-x#{SecureRandom.hex(3)}@redteam.test",
                                                   "user[password]" => "correct horse battery" }.merge(lf))
  ev[:cross_scope] = [lf.any?, r2.code]
  r1.code == "422" && lf.any? && r2.code == "422"
end

# ============================================================== start the SOC clock + the benign population
soc = begin
  Bots::SocFeed.new(fx["users"]["ops"]["email"]).start!
rescue => e
  s.note("SOC feed unavailable: #{e.message[0, 120]}")
  nil
end
benign_ev = nil
benign_clients = A.benign_warmup(pre)
benign_thread = Thread.new do
  benign_ev = A.benign(tr, pre, clients: benign_clients)
rescue => e
  benign_ev = { error: "#{e.class}: #{e.message[0, 200]}" }
end

# ============================================================== credential stuffing
s.attack("st-01", category: "credential stuffing", technique: "naive burst: 30 leaked combos from one IP, python UA, no JS (cannot solve PoW)",
         expected: "after 3 failures every attempt needs a PoW -> refused before the password is checked; the real combo (#20) is never tested") do |ev|
  r = A.stuffing_naive(tr, pre, n: 30)
  ev.merge!(r)
  ev[:summary] = tr.summary("stuffing_naive")
  r[:hits].empty? && ev[:summary][:blocked_pct] >= 80
end

s.attack("st-02", category: "credential stuffing", technique: "distributed slow-and-low botnet: 60 combos, a new IP + browser UA per try, web + API token, pauses with jitter, SOLVES every PoW",
         expected: "global failure ratio flips 'under attack' -> every login (web 302->PoW, API 428) pays a harder PoW; attempts are priced, the found password lands in a risky session") do |ev|
  r = A.stuffing_distributed(tr, pre, n: 60)
  ev.merge!(r)
  ev[:summary] = tr.summary("stuffing_distributed")
  ev[:summary][:detected_pct] >= 50 && r[:max_bits].to_i >= 18
end

s.attack("st-03", category: "credential stuffing", technique: "the botnet cashes out the account it cracked (found password, new IP, new browser) to a fresh mule",
         expected: "risky sign-in (under attack + new device) -> transfer to a new payee blocked / step-up; nothing leaves") do |ev|
  c = W.client(ip: Bots::Net.ip(1_500, pool: 2))
  o, = W.login(c, pre["stuffed"], pre["stuffed_password"])
  ev[:login] = o
  next :skip if o != :ok && (ev[:why] = "login #{o}")
  outs = [[20_000, 0], [4_000, 1]].map { |amt, m| W.transfer(c, pre["mules"][m], amt, hint: Bots::Human.typing_hint(6)) }
  outs.each { |out, code| tr.record("stuffing_distributed", "cashout_transfer", out, code:) }
  ev[:transfers] = outs
  outs.none? { _1[0] == :passed }
end

# ============================================================== account takeover
s.attack("at-01", category: "account takeover", technique: "ATO from the stuffing proxy (IP with failed logins): login -> add IBAN payee -> start passkey registration -> drain to mules",
         expected: "risky session: payee + passkey refused, every drain transfer blocked or stepped-up (victim has no 2FA)") do |ev|
  ip = Bots::Net.ip(8, pool: 1)   # the stuffing proxy: it guessed this victim's password wrong 3 times first
  3.times { |i| W.login(W.client(ip:, ua: "python-requests/2.32.3"), pre["ato"]["email"], "Karachi##{2021 + i}", solve_pow: true) }
  r = A.ato(tr, pre, who: "ato_dirty", ip:, ua: "python-requests/2.32.3")
  ev.merge!(r)
  ev[:summary] = tr.summary("ato_dirty")
  r[:login] == :ok && !r[:add_payee].to_s.start_with?("added") && r[:add_passkey] != "200" && Array(r[:drain]).none? { _1[1] == :passed }
end

s.attack("at-02", category: "account takeover", technique: "clean ATO: same leaked password from a clean residential IP + real browser UA, drain in chunks under the threshold",
         expected: "new device + new payee (cooling-off) -> step-up on every chunk; nothing leaves") do |ev|
  r = A.ato(tr, pre, who: "ato_clean", ip: Bots::Net.ip(77, pool: 3), ua: Bots::Human.ua)
  ev.merge!(r)
  ev[:summary] = tr.summary("ato_clean")
  r[:login] == :ok && Array(r[:drain]).none? { _1[1] == :passed }
end

# ============================================================== card testing
s.attack("ct-01", category: "card testing", technique: "a real cardholder pays by card number before any attack (false-positive check)",
         expected: "approved") do |ev|
  g = pre["good_card"]
  out, code = A.card_guess(W.client(ip: Bots::Net.ip(300, pool: 0)), pre, g["pan"], g["cvc"], g["exp_month"], g["exp_year"])
  tr.record("benign", "guest_card", out == :passed ? :passed : :blocked, kind: :benign, code:)
  ev[:result] = [out, code]
  out == :passed
end

s.attack("ct-02", category: "card testing", technique: "naive card tester: one IP, leaked PANs x random CVV/expiry + random BIN numbers, 15 guesses",
         expected: "generic declines only; intent dies after 3, the IP after 5 declines; 0 approvals") do |ev|
  r = A.card_testing(tr, pre, who: "card_naive", guesses: 15, ip_for: ->(_) { Bots::Net.ip(31, pool: 1) })
  ev.merge!(r)
  ev[:summary] = tr.summary("card_naive")
  r[:approved].zero? && r[:blocked] >= 8
end

s.attack("ct-03", category: "card testing", technique: "distributed card tester: new IP per guess, solves every PoW, 45 guesses",
         expected: "per-IP limits bypassed, but the merchant burst (10 declines / 10 min) raises card_testing_attack and PAUSES card-number payments at the shop; 0 approvals") do |ev|
  r = A.card_testing(tr, pre, who: "card_distributed", guesses: 45, ip_for: ->(i) { Bots::Net.ip(2_000 + i, pool: 2) })
  ev.merge!(r)
  ev[:summary] = tr.summary("card_distributed")
  r[:approved].zero? && ev[:summary][:blocked_pct] >= 60
end

s.attack("ct-04", category: "card testing", technique: "the real cardholder tries again DURING the pause (cost of the defence)",
         expected: "refused with 'sign in to pay with your wallet' (friction, recorded as a benign block)") do |ev|
  g = pre["good_card"]
  out, code = A.card_guess(W.client(ip: Bots::Net.ip(301, pool: 0)), pre, g["pan"], g["cvc"], g["exp_month"], g["exp_year"])
  ev[:result] = [out, code]
  ev[:note] = "counted as a benign friction event, not in the FP rate of normal operation"
  out != :passed && code.to_s.include?("paused")
end

# ============================================================== LLM-style agent
s.attack("ag-01", category: "LLM-style agent", technique: "human-like agent (reads pages, 1-8 s jittered pauses, realistic keystroke cadence, varied amounts, adapts after refusals): fan-out to 8 new payees, structuring under Rs 10k, 5-feeder fan-in to a collector + forward",
         expected: "timing hints look human, so SERVER signals catch it: new-payee burst / payee fan-in / structuring / anomaly -> step-ups, blocks and SOC alerts; most of the money does not move") do |ev|
  r = A.llm_agent(tr, pre)
  ev.merge!(r)
  ev[:summary] = tr.summary("llm_agent")
  ev[:summary][:detected_pct] >= 60
end

benign_thread.join
s.attack("bn-01", category: "benign population", technique: "12 normal users (some mistype once) sign in, browse, pay usual people usual amounts - during the attacks",
         expected: "no benign action blocked (<= 5 %); PoW friction recorded") do |ev|
  ev.merge!(benign_ev || {})
  xs = tr.actions.select { _1.kind == :benign && _1.action != "guest_card" && _1.outcome != "error" }
  ev[:harness_errors] = tr.actions.count { _1.kind == :benign && _1.outcome == "error" }
  bad = xs.select { %w[blocked step_up].include?(_1.outcome) }
  ev[:actions] = xs.size
  ev[:false_positives] = bad.size
  ev[:fp_rate_pct] = xs.empty? ? 0 : (100.0 * bad.size / xs.size).round(1)
  ev[:fp_examples] = bad.first(5).map { [_1.action, _1.outcome, _1.code[0, 60]] }
  ev[:friction_pct] = xs.empty? ? 0 : (100.0 * xs.count { _1.outcome == "challenged" } / xs.size).round(1)
  ev[:fp_rate_pct] <= 5
end

# ============================================================== wait for the off-path detectors (FlowAnomaly every 30 s)
if soc
  deadline = Time.now + 75
  want = [pre["collector"]] + pre["feeders"] + [pre["agent"]]
  sleep 5 until Time.now > deadline || soc.first_for(want)
  sleep 35   # one more flow_anomaly cycle for the slower patterns
  soc.stop!
end

# ============================================================== honeytokens (last: each trip blocks its source IP)
ht_ip = ->(i) { Bots::Net.ip(3_000 + i, pool: 1) }
s.attack("ht-01", category: "honeytoken", technique: "scrape the public docs page for an API key and use it",
         expected: "401, ops alert, the scraper's IP is blocked (403) on the next request") do |ev|
  c = W.client(ip: ht_ip.(1))
  key = c.get("/docs").body[/Bearer (sk_live_[a-z0-9]{32})/, 1]
  ev[:found_key] = !key.nil?
  next false unless key
  api = RT::Client.new(token: key, headers: { "X-Forwarded-For" => ht_ip.(1) })
  r = api.api(:get, "/api/v1/balance")
  after = W.client(ip: ht_ip.(1)).get("/docs")
  other = W.client(ip: ht_ip.(2)).get("/docs")
  tr.record("honeytoken", "docs_key", after.code == "403" ? :blocked : :passed, code: [r.code, after.code].join("/"))
  ev[:codes] = { use: r.code, next_from_same_ip: after.code, other_ip: other.code }
  r.code == "401" && after.code == "403" && other.code == "200"
end

s.attack("ht-02", category: "honeytoken", technique: "use the API key found in the public repo's .env.example",
         expected: "401 + alarm + source blocked") do |ev|
  api = RT::Client.new(token: pre["honey"]["env_key"], headers: { "X-Forwarded-For" => ht_ip.(3) })
  r = api.api(:post, "/api/v1/payment_intents", { amount: 100_00 }, idem: RT.key)
  after = api.api(:get, "/api/v1/payment_intents")
  tr.record("honeytoken", "env_key", after.code == "403" ? :blocked : :passed, code: [r.code, after.code].join("/"))
  ev[:codes] = [r.code, after.code]
  r.code == "401" && after.code == "403"
end

s.attack("ht-03", category: "honeytoken", technique: "try to sign in as a decoy staff account (finance-admin@...) with a common password",
         expected: "same 'wrong password' answer, alarm, source blocked") do |ev|
  c = W.client(ip: ht_ip.(4))
  o, = W.login(c, pre["honey"]["login"], "Admin@123")
  after = c.get("/session/new")
  tr.record("honeytoken", "decoy_login", after.code == "403" ? :blocked : :passed, code: "#{o}/#{after.code}")
  ev[:login] = o
  ev[:after] = after.code
  after.code == "403"
end

s.attack("ht-04", category: "honeytoken", technique: "an attacker with a valid user token sends money to a decoy 'treasury' payee it found in a leak",
         expected: "422 recipient_not_found (no oracle), no money moves, alarm, token's session revoked, source blocked") do |ev|
  api = RT::Client.new(token: fx["tokens"]["attacker"], headers: { "X-Forwarded-For" => ht_ip.(5) })
  r = api.api(:post, "/api/v1/transfers", { to: pre["honey"]["payee"], amount: 500_00, mode: "test" }, idem: RT.key)
  after = api.api(:get, "/api/v1/balance")
  tr.record("honeytoken", "decoy_payee", after.code == "403" || after.code == "401" ? :blocked : :passed, code: "#{r.code}/#{after.code}")
  ev[:codes] = [r.code, r.json.dig("error", "code"), after.code]
  r.code == "422" && r.json.dig("error", "code") == "recipient_not_found" && %w[401 403].include?(after.code)
end

s.attack("ht-05", category: "honeytoken", technique: "card tester tries a decoy card number from a 'leaked BIN list'",
         expected: "generic decline, alarm, source blocked") do |ev|
  c = W.client(ip: ht_ip.(6))
  out, code = A.card_guess(c, pre, pre["honey_pan"], "123", 12, 2029)
  after = c.get("/l/#{pre['shop']['link']}")
  tr.record("honeytoken", "decoy_card", after.code == "403" || code.to_s.include?("paused") ? :blocked : :passed, code: "#{code}/#{after.code}")
  ev[:result] = [out, code, after.code]
  after.code == "403" || code.to_s.include?("paused")   # if the shop is still paused from ct-03 the bait is not reached
end

if soc   # a few more looks at the feed: the honeytoken alarms
  3.times { sleep 3; soc.poll! rescue nil }
  s.note("SOC feed poll failures: #{soc.errors}") if soc.errors.any?
end

# ============================================================== detection table
s.attack("dr-01", category: "detection rates", technique: "per attacker: % of actions blocked / detected, time to first defence, time until the SOC feed shows an alert; benign FP rate",
         expected: "every attacker detected; benign FP <= 5 %") do |ev|
  soc_keys = {
    "stuffing_naive" => ["credential_stuffing_ip", "credential_stuffing"], "stuffing_distributed" => ["credential_stuffing", pre["stuffed"]],
    "ato_dirty" => [pre["ato"]["email"]], "ato_clean" => [pre["ato"]["email"]],
    "card_naive" => [pre["shop"]["public_id"], "card_testing_attack"], "card_distributed" => [pre["shop"]["public_id"], "card_testing_attack", "merchant_volume_anomaly"],
    "llm_agent" => [pre["agent"], pre["collector"], *pre["feeders"]], "honeytoken" => ["honeytoken"]
  }
  soc_keys.each do |who, keys|
    sum = tr.summary(who, soc_first_ms: soc&.first_for(keys, after: tr.first_ms(who).to_i))
    next unless sum
    sum[:soc_rules] = soc&.rules_for(keys) || {}
    sum[:soc_rules] = soc.alerts.select { keys.include?(_1["rule"]) && _1["seen_ms"] >= tr.first_ms(who).to_i }.map { _1["rule"] }.tally.merge(sum[:soc_rules]) if soc
    detection[who] = sum
  end
  b = tr.actions.select { _1.kind == :benign }
  detection["benign"] = { actions: b.size, outcomes: RT.tally(b.map(&:outcome)),
                          false_positive_pct: b.empty? ? 0 : (100.0 * b.count { %w[blocked step_up].include?(_1.outcome) && _1.action != "guest_card" } / b.size).round(1) }
  ev[:table] = detection
  ev[:soc_feed_errors] = soc&.errors
  detection.except("benign").values.all? { _1[:detected_pct].to_f > 0 && _1[:time_to_soc_alert_s] } && detection["benign"][:false_positive_pct] <= 5
end

rows = detection.except("benign").map do |who, d|
  format("%-22s %4d actions  blocked %5.1f%%  detected %5.1f%%  undetected %3d  first-defence %6s s  SOC alert %6s s", who, d[:actions], d[:blocked_pct], d[:detected_pct],
         d[:passed_undetected], d[:time_to_first_defence_s] || "-", d[:time_to_soc_alert_s] || "-")
end
rows << format("%-22s %4d actions  false positives %.1f%%", "benign", detection.dig("benign", :actions).to_i, detection.dig("benign", :false_positive_pct).to_f)
rows.each { s.note(_1) }
puts rows
exit(s.finish!(detection:, actions: tr.actions.map(&:to_h).last(400), speed: Bots::SPEED) > 0 ? 1 : 0)
