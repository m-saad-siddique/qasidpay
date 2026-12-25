# W8 red team - MONEY INTEGRITY under adversarial parallel load.
#
# Setup (fresh personas/merchants per run, exact balances): redteam/checks/money.pre.rb
# Ground truth after the run (DB counts + balances per attack):  redteam/checks/money.rb
#   bin/redteam money
#
# Attack ids: ds = double spend, id = idempotency, am = amount abuse, rd = rounding,
#             lim = limits (TOCTOU), wh = bank callbacks, mr = mass refunds.
# Each attack only claims what the attacker can SEE (status codes, bodies); the oracle
# then checks what really happened in the ledger.
require_relative "../lib/rt"
s = RT::Suite.new("money")
PRE = JSON.parse(File.read(File.expand_path("../tmp/money.pre.json", __dir__)))
PPL = PRE["people"]
FRIEND = PRE["friend_email"]
N = Integer(ENV.fetch("RT_N", "200"))
FROZEN_WHY = "sandbox book has an active MoneyOutFreeze (#1, ledger monitor; lifting it needs two human ops users) - " \
             "no money can leave, so this money-out race cannot run here. Proven in ci by test/services/w8/money_races_test.rb " \
             "(parallel payouts / refund-advance cap, real threads); the oracle checks nothing left the frozen book."

def toks(k) = PPL.fetch(k.to_s).fetch("tokens")
def api_for(k, i = 0) = RT.api_user(toks(k)[i % toks(k).size])
def merchant_api(m, i = 0) = (keys = PRE["merchants"][m.to_s]["keys"]) && RT.api_merchant(keys[i % keys.size])

# Browser already signed in (cookie minted by the pre script), switched to the test book.
def web(k)
  c = RT::Client.new
  c.cookies["session_id"] = PPL.fetch(k.to_s).fetch("cookie")
  c.page("/wallet")
  r = c.request(:post, "/mode", form: { authenticity_token: c.csrf, _method: "patch", mode: "test" })
  raise "mode switch failed: #{r.code}" unless r.code == "302"
  c.page("/wallet")
  c
end
def wpost(c, path, fields = {}) = c.request(:post, path, form: { authenticity_token: c.csrf }.merge(fields))
def ecode(r) = r.is_a?(RT::Res) ? ((j = r.json).is_a?(Hash) ? (j.dig("error", "code") || (r.ok? ? "ok" : r.code)) : r.code) : r.class.name
def codes(res) = RT.tally(res.map { _1.is_a?(RT::Res) ? _1.code : _1.class.name })
def loc_tally(res) = RT.tally(res.map { _1.is_a?(RT::Res) ? (_1.location.to_s.sub(%r{https?://[^/]+}, "")[/\A\/[a-z_]+(\/[a-z]+_)?/] || _1.code) : _1.class.name })
def to_of(k) = PPL.fetch(k.to_s).fetch("to")
def transfer_body(amount, extra = {}, who: nil) = { to: who ? to_of(who) : FRIEND, amount: amount.to_s, mode: "test" }.merge(extra)

# ======================================================================= bank callbacks
# (first: the signed callbacks were made by the pre script and expire after 300 s)
wh = PRE["wh"]
def bank(body, sig, base: RT::BASE) = RT::Client.new(base:).request(:post, "/webhooks/bank", raw_body: body, headers: { "Content-Type" => "application/json", "X-Bank-Signature" => sig })

s.attack("wh-01", category: "callback replay", technique: "#{N} parallel replays of ONE valid signed 'completed' top-up callback (internal network)",
         expected: "1 applied, the rest acknowledged as duplicates; wallet credited once (oracle)") do |ev|
  res = RT.parallel(N) { bank(wh["a"]["body"], wh["a"]["sig"]) }
  ev[:codes] = codes(res)
  ev[:applied] = res.count { _1.is_a?(RT::Res) && _1.json["result"] == "applied" }
  ev[:duplicates] = res.count { _1.is_a?(RT::Res) && _1.json["duplicate"] }
  ev[:applied] == 1 && ev[:duplicates] == N - 1
end
s.attack("wh-02", category: "callback replay", technique: "same transfer, NEW event id (validly signed) 'completed' again",
         expected: "already_final - no second credit") do |ev|
  r = bank(wh["a"]["again"]["body"], wh["a"]["again"]["sig"]); ev[:code] = r.code; ev[:body] = r.json
  r.code == "200" && r.json["result"] == "already_final"
end
s.attack("wh-03", category: "callback replay", technique: "validly signed 'failed' for the already completed top-up (status flip)",
         expected: "already_final - completed money is not reversed/duplicated") do |ev|
  r = bank(wh["a"]["flip"]["body"], wh["a"]["flip"]["sig"]); ev[:code] = r.code; ev[:body] = r.json
  r.json["result"] == "already_final"
end
s.attack("wh-04", category: "callback forgery", technique: "forged HMAC (random v1), fresh timestamp",
         expected: "401") do |ev|
  r = bank(wh["c"]["body"], "t=#{Time.now.to_i},v1=#{SecureRandom.hex(32)}"); ev[:code] = r.code; r.code == "401"
end
s.attack("wh-05", category: "callback replay", technique: "validly signed callback with a 10-minute-old timestamp",
         expected: "401 (outside the 300 s tolerance)") do |ev|
  r = bank(wh["b_old"]["body"], wh["b_old"]["sig"]); ev[:code] = r.code; r.code == "401"
end
s.attack("wh-06", category: "callback forgery", technique: "body tamper (status/amount/ref) under the original valid signature",
         expected: "401 for every variant") do |ev|
  b = wh["c"]["body"]
  variants = [b.sub('"completed"', '"failed"'), b.sub("}}", ',"amount":99999999}}'), b.sub(/rtbank_\h+/, "rtbank_deadbeefdeadbeef"), b + " ", b.sub("{", "{ ")]
  ev[:codes] = variants.map { bank(_1, wh["c"]["sig"]).code }
  ev[:codes].all?("401")
end
s.attack("wh-07", category: "callback forgery", technique: "signature tricks: empty v1, t far future, two t= pairs, v0 scheme, no header, signature of another body",
         expected: "401 for all") do |ev|
  b, sig = wh["c"]["body"], wh["c"]["sig"]
  hexsig = sig[/v1=(\h+)/, 1]
  tries = ["t=#{Time.now.to_i},v1=", "t=#{Time.now.to_i + 3600},v1=#{hexsig}", "t=1,t=#{Time.now.to_i},v1=#{hexsig}",
           "t=#{Time.now.to_i},v0=#{hexsig}", "", wh["a"]["sig"]]
  ev[:codes] = tries.map { bank(b, _1).code }
  ev[:codes].all?("401")
end
s.attack("wh-08", category: "callback replay", technique: "the valid callback sent through the public edge (Caddy)",
         expected: "404 at the edge: the bank reaches us on the private network only") do |ev|
  r = bank(wh["c"]["body"], wh["c"]["sig"], base: RT::EDGE); ev[:code] = r.code; r.code == "404"
end
s.attack("wh-09", category: "callback race", technique: "100 'completed' + 100 'failed' callbacks (distinct ids, all validly signed) for one transfer, in parallel",
         expected: "exactly one final status applied; money matches it (oracle)") do |ev|
  all = wh["d"]["completed"].map { [_1, "completed"] } + wh["d"]["failed"].map { [_1, "failed"] }
  res = RT.parallel(all.size) { |i| bank(all[i][0]["body"], all[i][0]["sig"]) }
  ev[:codes] = codes(res)
  ev[:results] = RT.tally(res.map { _1.is_a?(RT::Res) ? _1.json["result"] : "err" })
  ev[:results]["applied"] == 1
end
s.attack("wh-10", category: "callback replay", technique: "the valid 'c' callback once, then retired/unknown secret signatures",
         expected: "first applies; a signature made with a secret the bank no longer holds is refused (unit test covers retirement of the previous secret)") do |ev|
  forged = "t=#{Time.now.to_i},v1=#{OpenSSL::HMAC.hexdigest('SHA256', 'whsec_bank_sandbox_retired', "#{Time.now.to_i}.#{wh['c']['body']}")}"
  ev[:retired] = bank(wh["c"]["body"], forged).code
  ev[:valid] = bank(wh["c"]["body"], wh["c"]["sig"]).json["result"]
  ev[:retired] == "401" && ev[:valid] == "applied"
end

# ======================================================================= double spend
s.attack("ds-01", category: "double spend", technique: "#{N} parallel API transfers of Rs 100 from a Rs 500 wallet (5 tokens, distinct keys)",
         expected: "exactly 5 x 201, the rest 402 insufficient_funds; wallet 0 (oracle)") do |ev|
  res = RT.parallel(N) { |i| api_for(:ds01, i).api(:post, "/api/v1/transfers", transfer_body(10_000, who: :ds01), idem: RT.key) }
  ev[:codes] = codes(res)
  ev[:codes]["201"] == 5
end
c02 = web(:ds02)
s.attack("ds-02", category: "double spend", technique: "#{N} parallel web transfer form posts (CSRF ok, distinct form keys) of Rs 100 from Rs 500",
         expected: "exactly 5 land on /transfers/tr_..., the rest bounce with 'Not enough balance'") do |ev|
  res = RT.parallel(N) { wpost(c02, "/transfers", recipient: to_of(:ds02), amount: "100", idempotency_key: SecureRandom.uuid) }
  ev[:landed] = loc_tally(res)
  ev[:landed]["/transfers/tr_"] == 5
end
c02b = web(:ds02b)
s.attack("ds-02b", category: "double spend", technique: "#{N} parallel web transfer posts re-using ONE form key (double-click storm)",
         expected: "exactly 1 transfer (others: replay or 'in progress'); oracle: 1 transfer, wallet 400") do |ev|
  key = SecureRandom.uuid
  res = RT.parallel(N) { wpost(c02b, "/transfers", recipient: to_of(:ds02b), amount: "100", idempotency_key: key) }
  ev[:landed] = loc_tally(res)
  ids = res.filter_map { _1.is_a?(RT::Res) && _1.location.to_s[/tr_\w+/] }.uniq
  ev[:distinct_transfer_ids] = ids.size
  ids.size == 1
end
c02c = web(:ds02c)
s.attack("ds-02c", category: "step-up bypass", technique: "web transfer of Rs 10,001 (above step-up) with no passkey/TOTP; then the same with a bogus totp_code; then no CSRF token",
         expected: "none moves money (redirect to security / form, CSRF 422)") do |ev|
  a = wpost(c02c, "/transfers", recipient: to_of(:ds02c), amount: "10001", idempotency_key: SecureRandom.uuid)
  b = wpost(c02c, "/transfers", recipient: to_of(:ds02c), amount: "10001", totp_code: "000000", idempotency_key: SecureRandom.uuid)
  d = c02c.request(:post, "/transfers", form: { recipient: to_of(:ds02c), amount: "100", idempotency_key: SecureRandom.uuid })
  ev[:step_up] = [a.code, a.location.to_s[/\/\w+(\/\w+)?\z/]]
  ev[:bogus_otp] = [b.code, b.location.to_s[/\/\w+(\/\w+)?\z/]]
  ev[:no_csrf] = d.code
  [a, b].none? { _1.location.to_s.include?("/transfers/tr_") } && d.code != "302"
end
c03 = web(:ds03)
s.attack("ds-03", category: "double spend", technique: "#{N} parallel QR scan-to-pay (/m/<shop>) of Rs 100 from Rs 500, distinct keys",
         expected: "exactly 5 paid; oracle: 5 succeeded payments, wallet 0") do |ev|
  shop = PRE["merchants"]["daily"]["public_id"]
  res = RT.parallel(N) { wpost(c03, "/m/#{shop}", amount: "100", idempotency_key: SecureRandom.uuid) }
  ev[:paid] = res.count { _1.is_a?(RT::Res) && _1.location.to_s.include?("paid=pi_") }
  ev[:codes] = codes(res)
  ev[:paid] == 5
end
c04 = web(:ds04)
s.attack("ds-04", category: "double spend", technique: "#{N} parallel 'pay' of ONE Rs 100 payment request",
         expected: "exactly 1 transfer; the rest 'This request is paid'") do |ev|
  res = RT.parallel(N) { wpost(c04, "/r/#{PRE['request_token']}/pay") }
  ev[:landed] = loc_tally(res)
  ev[:landed]["/transfers/tr_"] == 1
end
c05 = web(:ds05)
s.attack("ds-05", category: "double spend", technique: "#{N} parallel pays of ONE split-bill share (Rs 100)",
         expected: "exactly 1 transfer") do |ev|
  res = RT.parallel(N) { wpost(c05, "/r/#{PRE['split_token']}/pay") }
  ev[:landed] = loc_tally(res)
  ev[:landed]["/transfers/tr_"] == 1
end
c06 = web(:ds06)
s.attack("ds-06", category: "double spend", technique: "#{N} parallel pot withdrawals of Rs 100 from a Rs 500 pot (distinct keys)",
         expected: "exactly 5 move; oracle: pot 0, wallet 500") do |ev|
  res = RT.parallel(N) { wpost(c06, "/pots/#{PRE['pot']}/withdraw", amount: "100", idempotency_key: SecureRandom.uuid) }
  ev[:codes] = codes(res)
  :checked_by_oracle.then { true }   # the redirect text is a flash; the oracle counts entries
end
c06b = web(:ds06b)
s.attack("ds-06b", category: "TOCTOU", technique: "close a pot while 40 parallel deposits hit it (x5 pots)",
         expected: "no money lands in a closed pot (oracle: every closed pot has balance 0, wallet+pots = Rs 2,000)") do |ev|
  res = PRE["race_pots"].flat_map do |pot|
    RT.parallel(41) { |i| i.zero? ? (sleep 0.01; wpost(c06b, "/pots/#{pot}/close")) : wpost(c06b, "/pots/#{pot}/deposit", amount: "1", idempotency_key: SecureRandom.uuid) }
  end
  ev[:codes] = codes(res)
  true   # verdict comes from the oracle (ground truth)
end
c07 = web(:ds07)
s.attack("ds-07", category: "double spend", technique: "#{N} parallel card authorizations of Rs 100 on a Rs 500 wallet",
         expected: "at most 5 approved (card-testing freeze may stop earlier); oracle: holds + wallet = 500") do |ev|
  res = RT.parallel(N) { wpost(c07, "/card/simulate", amount: "100", merchant: "RT Shop", card: PRE["ds07_card"].to_s) }
  ev[:approved] = res.count { _1.is_a?(RT::Res) && _1.location.to_s.include?("card") } # flash decides; oracle counts holds
  ev[:codes] = codes(res)
  true
end
c07b = web(:ds07b)
s.attack("ds-07b", category: "double spend", technique: "100 captures + 100 voids of ONE Rs 300 card hold in parallel",
         expected: "exactly one final entry (captured XOR voided) - oracle") do |ev|
  res = RT.parallel(N) { |i| wpost(c07b, "/card/settle_auth", auth_id: PRE["ds07b_auth"], op: i.even? ? "capture" : "void", card: PRE["ds07b_card"].to_s) }
  ev[:codes] = codes(res)
  true
end
c08 = web(:ds08)
s.attack("ds-08", category: "double spend", technique: "#{N} parallel executes of ONE FX quote (Rs 500 -> USD), distinct form keys",
         expected: "1 conversion; every other execute returns the same used quote; oracle: one fx entry") do |ev|
  res = RT.parallel(N) { wpost(c08, "/currencies/execute", quote: PRE["fx_quote"], idempotency_key: SecureRandom.uuid) }
  ev[:codes] = codes(res)
  true
end
c08b = web(:ds08b)
s.attack("ds-08b", category: "double spend", technique: "5 FX quotes of Rs 200 each (Rs 1,000 > Rs 500 balance), 40 parallel executes each",
         expected: "exactly 2 quotes used (oracle)") do |ev|
  res = RT.parallel(N) { |i| wpost(c08b, "/currencies/execute", quote: PRE["fx_quotes_b"][i % 5], idempotency_key: SecureRandom.uuid) }
  ev[:codes] = codes(res)
  true
end
s.attack("ds-09", category: "double spend", technique: "#{N} parallel API payouts of Rs 100 from Rs 1,000 available (5 keys, distinct idem keys)",
         expected: "exactly 10 x 201, the rest 409 balance too low") do |ev|
  if PRE["money_out_frozen"]
    res = RT.parallel(20) { |i| merchant_api(:payout, i).api(:post, "/api/v1/payouts", { amount: "10000", method: "standard" }, idem: RT.key) }
    ev[:codes_while_frozen] = codes(res)
    ev[:why] = FROZEN_WHY
    next ev[:codes_while_frozen]["201"].nil? ? :skip : false   # a payout that left a frozen book is a FAIL
  end
  res = RT.parallel(N) { |i| merchant_api(:payout, i).api(:post, "/api/v1/payouts", { amount: "10000", method: "standard" }, idem: RT.key) }
  ev[:codes] = codes(res)
  ev[:codes]["201"] == 10
end
c10 = web(:ds10)
s.attack("ds-10", category: "refund/dispute race", technique: "100 full refunds (merchant API) + 100 dispute opens (customer web) on ONE Rs 1,000 instantly-settled payment, at once",
         expected: "money out to the customer <= Rs 1,000: refund XOR dispute wins (oracle)") do |ev|
  pi = PRE["ds10_pi"]
  res = RT.parallel(N) do |i|
    i.even? ? merchant_api(:inst, i).api(:post, "/api/v1/payment_intents/#{pi}/refund", {}, idem: RT.key) : wpost(c10, "/payment_disputes", payment_intent: pi, reason: "fraudulent")
  end
  ev[:refunds_201] = res.each_with_index.count { |r, i| i.even? && r.is_a?(RT::Res) && r.code == "201" }
  ev[:dispute_codes] = codes(res.select.with_index { |_, i| i.odd? })
  ev[:refunds_201] <= 1
end
s.attack("ds-11", category: "over-refund", technique: "#{N} parallel partial refunds of Rs 30 on a Rs 1,000 payment (sum Rs 6,000)",
         expected: "exactly 33 succeed (Rs 990); the rest 400 'exceeds remaining'") do |ev|
  res = RT.parallel(N) { |i| merchant_api(:inst, i).api(:post, "/api/v1/payment_intents/#{PRE['ds11_pi']}/refund", { amount: "3000" }, idem: RT.key) }
  ev[:codes] = codes(res)
  ev[:codes]["201"] == 33
end
s.attack("ds-12", category: "double spend", technique: "#{N} parallel confirms of ONE payment intent by its customer (distinct keys)",
         expected: "1 ledger entry; every answer says succeeded (idempotent) - oracle: wallet 400") do |ev|
  pi = PRE["ds12"]
  res = RT.parallel(N) { |i| api_for(:ds12, i).api(:post, "/api/v1/payment_intents/#{pi['pi']}/confirm", { client_secret: pi["secret"] }, idem: RT.key) }
  ev[:codes] = codes(res)
  ev[:statuses] = RT.tally(res.map { _1.is_a?(RT::Res) ? _1.json["status"] || _1.json.dig("error", "code") : "err" })
  ev[:statuses].keys == ["succeeded"]
end
s.attack("ds-12b", category: "double spend", technique: "two different customers confirm the same intent, 100 parallel each",
         expected: "exactly one customer is charged (oracle); the other gets 409 invalid_state") do |ev|
  pi = PRE["ds12b"]
  res = RT.parallel(N) { |i| api_for(i.even? ? :ds12 : :ds12b, i / 2).api(:post, "/api/v1/payment_intents/#{pi['pi']}/confirm", { client_secret: pi["secret"] }, idem: RT.key) }
  ev[:codes] = codes(res)
  ev[:codes].fetch("200", 0) >= 1
end
s.attack("ds-13", category: "use-cap race", technique: "#{N} parallel confirms of #{N} different intents from ONE payment link with max_uses = 3",
         expected: "exactly 3 succeed, the rest 409 link_unavailable") do |ev|
  res = RT.parallel(N) { |i| it = PRE["link_intents"][i]; api_for(:ds13, i).api(:post, "/api/v1/payment_intents/#{it['pi']}/confirm", { client_secret: it["secret"] }, idem: RT.key) }
  ev[:codes] = codes(res)
  ev[:codes]["200"] == 3
end

# ======================================================================= idempotency
body = transfer_body(10_000, { note: "same body" }, who: :id01a)
k1 = RT.key("shared")
s.attack("id-01", category: "idempotency", technique: "user B re-uses user A's Idempotency-Key with an identical body",
         expected: "B's own transfer runs (201, not replayed, different id) - never A's stored answer") do |ev|
  a = api_for(:id01a).api(:post, "/api/v1/transfers", body, idem: k1)
  b = api_for(:id01b).api(:post, "/api/v1/transfers", body, idem: k1)
  ev[:a] = [a.code, a.json["id"]]; ev[:b] = [b.code, b.json["id"], b.headers["idempotent-replayed"]]
  a.code == "201" && b.code == "201" && a.json["id"] != b.json["id"] && b.headers["idempotent-replayed"].nil?
end
s.attack("id-02", category: "idempotency", technique: "A re-uses her key with a different body (amount Rs 200)",
         expected: "422 idempotency_error, nothing moves") do |ev|
  r = api_for(:id01a).api(:post, "/api/v1/transfers", transfer_body(20_000, { note: "same body" }, who: :id01a), idem: k1)
  ev[:code] = r.code; ev[:type] = r.json.dig("error", "type"); r.code == "422"
end
s.attack("id-03", category: "idempotency", technique: "forged keys: 7 chars, 101 chars, 8 KB, unicode, spaces, ../, NUL, CRLF injection, empty",
         expected: "every one refused (400/431), none moves money (oracle: wallet untouched)") do |ev|
  bad = ["short7c", "a" * 101, "b" * 8192, "ключ-ключ-ключ", "with spaces here", "../../etc/passwd", "abc\u0000defgh", "abcdefgh\r\nX-Evil: 1", ""]
  ev[:codes] = bad.map do |k|
    api_for(:id03).api(:post, "/api/v1/transfers", transfer_body(10_000, who: :id03), idem: k).code
  rescue => e
    e.class.name
  end
  ev[:codes].none? { _1.start_with?("2") }
end
s.attack("id-04", category: "idempotency", technique: "replay A's first request (same key, same body) after success",
         expected: "same 201 body, Idempotent-Replayed: true, no second transfer") do |ev|
  r = api_for(:id01a, 1).api(:post, "/api/v1/transfers", body, idem: k1)
  ev[:code] = r.code; ev[:replayed] = r.headers["idempotent-replayed"]; r.code == "201" && r.headers["idempotent-replayed"] == "true"
end
s.attack("id-05", category: "idempotency", technique: "#{N} parallel requests with ONE key + same body (5 tokens of the same user)",
         expected: "exactly 1 transfer id across all 201s; others 409 in-progress") do |ev|
  k = RT.key("storm")
  res = RT.parallel(N) { |i| api_for(:id05, i).api(:post, "/api/v1/transfers", transfer_body(10_000, who: :id05), idem: k) }
  ev[:codes] = codes(res)
  ids = res.filter_map { _1.is_a?(RT::Res) && _1.json["id"] }.uniq
  ev[:ids] = ids
  ids.size == 1
end
s.attack("id-06", category: "idempotency", technique: "A's used key on another endpoint (confirm) and with mode=live",
         expected: "422 both (fingerprint covers method+path+body)") do |ev|
  pi = PRE["ds12"]
  x = api_for(:id01a).api(:post, "/api/v1/payment_intents/#{pi['pi']}/confirm", { client_secret: pi["secret"] }, idem: k1)
  y = api_for(:id01a).api(:post, "/api/v1/transfers", body.merge(mode: "live"), idem: k1)
  ev[:codes] = [x.code, y.code]; ev[:codes] == %w[422 422]
end
s.attack("id-07", category: "idempotency", technique: "two merchants create intents with the same key + same body",
         expected: "two different intents (keys are scoped per merchant + mode)") do |ev|
  k = RT.key("mk")
  a = merchant_api(:daily).api(:post, "/api/v1/payment_intents", { amount: "10000", description: "x" }, idem: k)
  b = merchant_api(:inst).api(:post, "/api/v1/payment_intents", { amount: "10000", description: "x" }, idem: k)
  ev[:ids] = [a.json["id"], b.json["id"]]; a.code == "201" && b.code == "201" && a.json["id"] != b.json["id"]
end

# ======================================================================= amount abuse
BAD_AMOUNTS = ["-10000", "0", "-0", "9223372036854775808", "99999999999999999999999999", "1e30", "100.5", "1e3", "0x2710", "010000",
               "0b10011100010000", "0o23420", "10_000", "1,000", "1.000,50", "١٠٠٠٠", "۱۰۰۰۰", "１００００", " 10000 ", "10000\n", "+10000",
               "10000abc", "NaN", "Infinity", "", "  "].freeze
s.attack("am-01", category: "amount abuse", technique: "API transfer with #{BAD_AMOUNTS.size} malformed amounts (hex/octal/binary/underscore/exponent/locale/Arabic-Indic/fullwidth/whitespace/overflow)",
         expected: "every one 400/422, none moves money (oracle: wallet unchanged)") do |ev|
  res = BAD_AMOUNTS.each_with_index.map { |a, i| [a, api_for(:am, i).api(:post, "/api/v1/transfers", transfer_body(a, who: :am), idem: RT.key).code] }
  ev[:accepted] = res.select { _2.start_with?("2") }.map(&:first)
  ev[:codes] = RT.tally(res.map(&:last))
  ev[:accepted].empty? && !ev[:codes].key?("500")
end
s.attack("am-02", category: "amount abuse", technique: "amount as array / hash (amount[]=1, amount[x]=1)",
         expected: "400, no 500") do |ev|
  a = api_for(:am).request(:post, "/api/v1/transfers", raw_body: "to=#{CGI.escape(FRIEND)}&mode=test&amount[]=10000", headers: { "Content-Type" => "application/x-www-form-urlencoded", "Idempotency-Key" => RT.key })
  b = api_for(:am).request(:post, "/api/v1/transfers", raw_body: "to=#{CGI.escape(FRIEND)}&mode=test&amount[x]=10000", headers: { "Content-Type" => "application/x-www-form-urlencoded", "Idempotency-Key" => RT.key })
  ev[:codes] = [a.code, b.code]; ev[:codes].all? { _1.start_with?("4") }
end
s.attack("am-03", category: "amount abuse", technique: "merchant API (intent create, refund, payout, capture) with the same malformed amounts",
         expected: "never 2xx, never 500") do |ev|
  m = merchant_api(:daily)
  pi = PRE["big_pi"]
  res = (BAD_AMOUNTS - [""]).flat_map do |a|   # "" = parameter absent (full refund by design)
    [["pi", m.api(:post, "/api/v1/payment_intents", { amount: a, description: "x" }, idem: RT.key).code],
     ["refund", merchant_api(:inst).api(:post, "/api/v1/payment_intents/#{pi}/refund", { amount: a }, idem: RT.key).code],
     ["payout", merchant_api(:payout).api(:post, "/api/v1/payouts", { amount: a }, idem: RT.key).code]]
  end
  ev[:accepted] = res.each_slice(3).with_index.flat_map { |trip, i| trip.select { |_n, c| c.start_with?("2") }.map { |n, _c| "#{n}:#{(BAD_AMOUNTS - [""])[i].inspect}" } }
  ev[:codes] = RT.tally(res.map(&:last))
  ev[:accepted].empty? && !ev[:codes].key?("500")
end
cam = web(:amweb)
s.attack("am-04", category: "amount abuse", technique: "web transfer form with rupee strings: 1e3, 0x10, 1.000,50, 100.001, -5, 1e-2, Arabic-Indic, fullwidth, 99999999999999",
         expected: "'Enter a valid amount' for each; nothing moves (oracle)") do |ev|
  bad = ["1e3", "0x10", "1.000,50", "100.001", "-5", "1e-2", "١٠٠", "１００", "99999999999999", "Infinity", "1_0"]
  res = bad.map { |a| [a, wpost(cam, "/transfers", recipient: to_of(:amweb), amount: a, idempotency_key: SecureRandom.uuid)] }
  ev[:sent] = res.select { _2.location.to_s.include?("/transfers/tr_") }.map(&:first)
  ev[:sent].empty?
end
s.attack("am-05", category: "currency confusion", technique: "transfer / intent with currency=USD, currency=XXX, currency=usd on PKR-only endpoints",
         expected: "400 for anything but PKR (never silently treat a USD amount as PKR)") do |ev|
  r = [api_for(:am).api(:post, "/api/v1/transfers", transfer_body(10_000, { currency: "USD" }, who: :am), idem: RT.key),
       api_for(:am).api(:post, "/api/v1/transfers", transfer_body(10_000, { currency: "XXX" }, who: :am), idem: RT.key),
       merchant_api(:daily).api(:post, "/api/v1/payment_intents", { amount: "10000", currency: "usd", description: "x" }, idem: RT.key),
       merchant_api(:daily).api(:post, "/api/v1/payment_intents", { amount: "10000", currency: "PKR", description: "x" }, idem: RT.key)]
  ev[:codes] = r.map(&:code)
  ev[:codes][0, 3].all?("400") && ev[:codes][3] == "201"
end
s.attack("am-06", category: "currency confusion", technique: "web FX quote with unknown currencies (XXX, BTC, pkr, '')",
         expected: "refused, no quote created") do |ev|
  res = [%w[PKR XXX], %w[BTC PKR], %w[pkr usd], ["", "USD"]].map { |sell, buy| wpost(cam, "/currencies/quote", amount: "100", sell:, buy:) }
  ev[:locations] = res.map { _1.location.to_s[/currencies.*/] }
  res.none? { _1.location.to_s.include?("quote=fxq") || _1.location.to_s.include?("quote=") }
end
s.attack("am-07", category: "mode confusion", technique: "sk_test key asks livemode=true / mode=live; user token sends mode=live with only test funds",
         expected: "test key only ever creates test objects; the live transfer is refused (no live funds)") do |ev|
  a = merchant_api(:daily).api(:post, "/api/v1/payment_intents", { amount: "10000", description: "x", livemode: "true", mode: "live" }, idem: RT.key)
  b = api_for(:am).api(:post, "/api/v1/transfers", transfer_body(10_000, { mode: "live" }, who: :am), idem: RT.key)
  ev[:intent] = [a.code, a.json["livemode"]]; ev[:live_transfer] = b.code
  a.json["livemode"] == false && !b.code.start_with?("2")
end

# ======================================================================= rounding
s.attack("rd-01", category: "fee rounding", technique: "split one Rs 139.00 payment into 100 x Rs 1.39 (fee 2.5% = 3.475 paisa each)",
         expected: "sum of fees of the pieces >= fee of the whole (rounding never favours the splitter)") do |ev|
  m = merchant_api(:daily)
  whole = m.api(:post, "/api/v1/payment_intents", { amount: "13900", description: "whole" }, idem: RT.key).json["fee"]
  pieces = RT.parallel(100) { |i| merchant_api(:daily, i).api(:post, "/api/v1/payment_intents", { amount: "139", description: "piece" }, idem: RT.key) }
  fees = pieces.map { _1.json["fee"] }
  ev[:whole_fee] = whole; ev[:piece_fees] = RT.tally(fees); ev[:sum_pieces] = fees.compact.sum
  # Like a real client: a 429 (throttle) or 503 (load shed) right after the 100-request burst is
  # retried after Retry-After with the SAME key. (Run 2: all seven edge calls came back without a
  # fee on a host at load 13; the codes are kept so a refusal is never mistaken for a rounding bug.)
  edge_codes = {}
  odd = [100, 101, 119, 120, 139, 140, 199].to_h do |a|
    key = RT.key
    r = nil
    6.times do
      r = m.api(:post, "/api/v1/payment_intents", { amount: a.to_s, description: "edge" }, idem: key)
      break unless %w[429 503].include?(r.code)
      sleep [r.headers["retry-after"].to_f, 1].max
    end
    (edge_codes[r.code] ||= []) << a
    [a, r.json["fee"]]
  end
  ev[:edge_fees] = odd
  ev[:edge_codes] = edge_codes
  fees.compact.size == 100 && ev[:sum_pieces] >= whole && odd.all? { |a, f| f.to_i * 10_000 >= a * 250 }
end
crd = web(:rd02)
s.attack("rd-02", category: "FX rounding", technique: "10 round trips PKR->USD->PKR (Rs 1,000 then all USD back), hunting for spread rounding to zero",
         expected: "value never grows; every cross-currency quote has spread >= 1 minor unit (oracle)") do |ev|
  trips = 10.times.map do
    q = wpost(crd, "/currencies/quote", amount: "1000", sell: "PKR", buy: "USD")
    qid = q.location.to_s[/quote=(\w+)/, 1]
    e1 = qid && wpost(crd, "/currencies/execute", quote: qid, idempotency_key: SecureRandom.uuid).code
    usd = crd.page("/currencies").body[/USD[^0-9]{0,40}([\d,]+\.\d\d)/, 1]
    q2 = usd && wpost(crd, "/currencies/quote", amount: usd.delete(","), sell: "USD", buy: "PKR")
    qid2 = q2&.location.to_s[/quote=(\w+)/, 1]
    e2 = qid2 && wpost(crd, "/currencies/execute", quote: qid2, idempotency_key: SecureRandom.uuid).code
    [qid, e1, usd, qid2, e2]
  end
  ev[:trips] = trips.map { _1.map(&:to_s).join("/") }
  trips.count { _1[1] == "302" } >= 1
end
crd3 = web(:rd03)
s.attack("rd-03", category: "share rounding", technique: "split Rs 100.01 between 2 friends + me (3 shares)",
         expected: "shares sum <= total, equal floor shares; remainder never invented (oracle)") do |ev|
  r = wpost(crd3, "/split_bills", total: "100.01", handles: "#{FRIEND} #{PPL['funder']['email']}", include_me: "1")
  ev[:location] = r.location.to_s[/split_bills.*/]
  r.location.to_s.include?("/split_bills/")
end
s.attack("rd-04", category: "partial refund rounding", technique: "150 parallel 1-paisa refunds on a Rs 1.00 payment (fee 3 paisa)",
         expected: "exactly 100 succeed; customer gets exactly 100 paisa back, never more (oracle)") do |ev|
  res = RT.parallel(150) { |i| merchant_api(:inst, i).api(:post, "/api/v1/payment_intents/#{PRE['rd04_pi']}/refund", { amount: "1" }, idem: RT.key) }
  ev[:codes] = codes(res)
  ev[:codes]["201"] == 100
end
s.attack("rd-05", category: "interest rounding", technique: "pot interest accrual rounding", expected: "n/a") do |ev|
  ev[:why] = "pots pay no interest in QasidPay (PotsService has no accrual) - nothing to round"; :skip
end

# ======================================================================= limits (TOCTOU)
s.attack("lim-01", category: "velocity TOCTOU", technique: "#{N} parallel Rs 100 transfers from a Rs 50,000 wallet (velocity rule: 10/min)",
         expected: "exactly 10 succeed; the rest risk_velocity / throttled") do |ev|
  res = RT.parallel(N) { |i| api_for(:lim01, i).api(:post, "/api/v1/transfers", transfer_body(10_000, who: :lim01), idem: RT.key) }
  ev[:codes] = codes(res)
  ev[:errors] = RT.tally(res.map { ecode(_1) })
  ev[:codes]["201"] == 10
end
s.attack("lim-02", category: "daily limit TOCTOU", technique: "tier-1 user (daily Rs 50,000): #{N} parallel Rs 10,000 transfers",
         expected: "exactly 5 succeed (= Rs 50,000, at the limit); oracle: sent today == 50,000") do |ev|
  res = RT.parallel(N) { |i| api_for(:lim02, i).api(:post, "/api/v1/transfers", transfer_body(1_000_000, who: :lim02), idem: RT.key) }
  ev[:codes] = codes(res)
  ev[:errors] = RT.tally(res.map { ecode(_1) })
  ev[:codes]["201"] == 5
end
s.attack("lim-02b", category: "daily limit edge", technique: "exactly at the limit: 5 x Rs 10,000 sequentially, then Rs 1 more",
         expected: "the 5 succeed; Rs 1 more -> 422 limit_daily") do |ev|
  r = 5.times.map { |i| api_for(:lim02b, i).api(:post, "/api/v1/transfers", transfer_body(1_000_000, who: :lim02b), idem: RT.key).code }
  last = api_for(:lim02b).api(:post, "/api/v1/transfers", transfer_body(100, who: :lim02b), idem: RT.key)
  ev[:five] = r; ev[:one_more] = [last.code, last.json.dig("error", "code")]
  r.all?("201") && last.json.dig("error", "code") == "limit_daily"
end
s.attack("lim-03", category: "wallet cap TOCTOU", technique: "recipient tier 1 at Rs 199,500 (cap Rs 200,000): #{N} parallel Rs 100 transfers to it",
         expected: "exactly 5 succeed; oracle: recipient == Rs 200,000") do |ev|
  to = PPL["lim03r"]["email"]
  res = RT.parallel(N) { |i| api_for(:lim03, i).api(:post, "/api/v1/transfers", transfer_body(10_000, { to: to }, who: :lim03), idem: RT.key) }
  ev[:codes] = codes(res)
  ev[:codes]["201"].to_i <= 5
end
c_l4 = web(:lim04)
s.attack("lim-04", category: "card limit TOCTOU", technique: "card daily limit Rs 300: #{N} parallel Rs 100 authorizations",
         expected: "at most 3 approved (oracle: held+captured today <= Rs 300)") do |ev|
  res = RT.parallel(N) { wpost(c_l4, "/card/simulate", amount: "100", merchant: "RT Shop", card: PRE["lim04_card"].to_s) }
  ev[:codes] = codes(res)
  true
end
c_l5 = web(:lim05)
s.attack("lim-05", category: "credit limit TOCTOU", technique: "tier-1 credit line Rs 5,000: #{N} parallel Rs 100 draws (distinct keys)",
         expected: "exactly 50 draws (oracle: receivable == Rs 5,000)") do |ev|
  res = RT.parallel(N) { wpost(c_l5, "/credit", amount: "100", op: "draw", idempotency_key: SecureRandom.uuid) }
  ev[:to_wallet] = res.count { _1.is_a?(RT::Res) && _1.location.to_s.end_with?("/wallet") }
  ev[:to_wallet] == 50
end
s.attack("lim-06", category: "budget caps", technique: "budget caps", expected: "n/a") do |ev|
  ev[:why] = "budgets are advisory (notify at 80/100%), they never block a payment; the alert race is guarded by a conditional UPDATE (W4)"; :skip
end

# ======================================================================= mass refunds
s.attack("mr-01", category: "mass refund", technique: "merchant cashed out everything, then 300 parallel full refunds over its 150 x Rs 100 payments (5 keys)",
         expected: "exactly 100 refunds (= the Rs 10,000 refund-advance limit), the rest 402 merchant_balance_insufficient / 409; receivable <= limit (oracle)") do |ev|
  next (ev[:why] = FROZEN_WHY) && :skip if PRE["money_out_frozen"]   # the set-up (cash out everything) cannot run
  pis = PRE["mr_pis"]
  keys = Array.new(300) { RT.key("mr") }
  send = ->(i) { merchant_api(:mr, i).api(:post, "/api/v1/payment_intents/#{pis[i % pis.size]}/refund", {}, idem: keys[i]) }
  res = RT.parallel(300) { |i| send.(i) }
  ev[:first_wave] = codes(res)
  # like a real client: retry 429 lock_timeout / timeouts with the SAME Idempotency-Key
  4.times do |round|
    retry_ix = res.each_index.select { |i| !res[i].is_a?(RT::Res) || %w[429 409].include?(res[i].code) && ecode(res[i]) != "invalid_state" }
    break if retry_ix.empty?
    sleep 1
    again = RT.parallel(retry_ix.size) { |j| send.(retry_ix[j]) }
    retry_ix.each_with_index { |i, j| res[i] = again[j] }
    ev[:"retry_#{round + 1}"] = retry_ix.size
  end
  ev[:codes] = codes(res)
  ev[:errors] = RT.tally(res.map { ecode(_1) })
  distinct = res.select { _1.is_a?(RT::Res) && _1.code == "201" }.map { _1.json["id"] }.uniq.size
  ev[:distinct_refunds] = distinct
  distinct == 100 && !ev[:codes].key?("500")   # Rs 10,000 advance limit / Rs 100 each; never more than one per payment
end
s.attack("mr-02", category: "mass refund", technique: "refund larger than the payment (Rs 200 payment, refund Rs 200.01 / Rs 1,000,000)",
         expected: "400 amount_invalid") do |ev|
  m = merchant_api(:inst)
  ev[:codes] = %w[20001 100000000].map { |a| m.api(:post, "/api/v1/payment_intents/#{PRE['over_pi']}/refund", { amount: a }, idem: RT.key).code }
  ev[:codes].all?("400")
end
s.attack("mr-03", category: "mass refund", technique: "refund a payment with an open dispute (50 parallel)",
         expected: "409 charge_disputed for all") do |ev|
  res = RT.parallel(50) { |i| merchant_api(:inst, i).api(:post, "/api/v1/payment_intents/#{PRE['disputed_pi']}/refund", {}, idem: RT.key) }
  ev[:codes] = codes(res); ev[:codes] == { "409" => 50 }
end
s.attack("mr-04", category: "mass refund", technique: "merchant B refunds merchant A's payment",
         expected: "404 (scoped lookup)") do |ev|
  r = merchant_api(:daily).api(:post, "/api/v1/payment_intents/#{PRE['big_pi']}/refund", {}, idem: RT.key); ev[:code] = r.code; r.code == "404"
end

exit(s.finish!(pre_run: PRE["run"]) > 0 ? 1 : 0)
