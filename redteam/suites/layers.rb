# rt-service: redteam
# W8 red team - NEW DEFENCE LAYERS (docs/upgrade/W8-parts/layers-*.md), one runnable suite:
#   ly-e*/ly-t*  egress allowlist + database mTLS          (redteam/lib/layers_egress.rb)
#   ly-s*        sanctions / PEP screening                 (redteam/lib/layers_sanctions.rb)
#   ly-i*        IBAN checksum                             (redteam/lib/layers_iban.rb)
#   ly-b*        merchant circuit breaker (mass refunds)   (below)
#   ly-d*        dual control on large payouts             (below)
#   ly-m*, ly-a* ledger monitor -> money-out freeze, signed audit chain: these need a DATABASE-OWNER
#                attacker (inject an unbalanced entry, rewrite an audit row), so bin/redteam runs
#                redteam/ci/layers.rb in the ci container against the ci TEST database first and the
#                verdicts are reported here (redteam/tmp/layers.ci.json).
# Setup: redteam/checks/layers.pre.rb   Oracle (DB ground truth, inside web): redteam/checks/layers.rb
#   bin/redteam layers
require_relative "../lib/rt"
require_relative "../lib/layers_egress"
require_relative "../lib/layers_iban"   # (also loads layers_sanctions)
s = RT::Suite.new("layers")
fx = RT.fx
PRE = JSON.parse(File.read(File.expand_path("../tmp/layers.pre.json", __dir__)))
FROZEN = PRE["frozen"]   # sandbox book frozen by the ledger monitor -> payouts are refused before dual control / breaker
def frozen_skip(ev, what)
  ev[:why] = "sandbox book has an active MoneyOutFreeze (ledger monitor; lifting it needs two human ops users) - every payout is refused " \
             "before #{what}. Proven instead by test/services/w8/layers_#{what == 'dual control' ? 'dual_control' : 'breaker'}_test.rb (real threads)."
  :skip
end
CI = (JSON.parse(File.read(File.expand_path("../tmp/layers.ci.json", __dir__))) rescue { "error" => "no ci phase output" })

def mapi(m, i = 0) = RT.api_merchant(PRE[m]["keys"][i % PRE[m]["keys"].size])
def ecode(r) = (r.is_a?(RT::Res) ? (r.json.dig("error", "code") || r.code) : r.to_s)
def codes(rs) = RT.tally(rs.map { _1.is_a?(RT::Res) ? _1.code : _1.class.name })

# ---------------------------------------------------------------- earlier layers
RT::Layers.egress(s, fx)
RT::Layers.sanctions(s, fx)
RT::Layers.iban(s, fx)

# ---------------------------------------------------------------- 3. circuit breaker
lim = PRE["limits"]["refund_minor_10m"]
allowed = lim / 1_000_00   # Rs 1,000 payments
s.attack("ly-b01", category: "circuit breaker", technique: "mass refund script: 120 parallel full refunds (Rs 1,000 each) over 5 API keys of one merchant",
         expected: "at most #{allowed} refunds (= Rs #{lim / 100} per 10 min), the rest 409 refunds_paused; no 500",
         fix: "MerchantBreaker.admit_refund! counts refund velocity under the breaker row lock before the refund transaction") do |ev|
  res = RT.parallel(120) { |i| mapi("brk", i).api(:post, "/api/v1/payment_intents/#{PRE['brk']['pis'][i]}/refund", {}, idem: RT.key("ly-b")) }
  # a real client retries 429 lock_timeout with the same key - here a fresh one is fine: each payment is refunded at most once
  ev[:codes] = codes(res)
  ev[:errors] = RT.tally(res.map { ecode(_1) })
  ok = res.count { _1.is_a?(RT::Res) && _1.code == "201" }
  ev[:refunded] = ok
  ok <= allowed && ok.positive? && ev[:errors].key?("refunds_paused") && !ev[:codes].key?("500")
end
s.attack("ly-b02", category: "circuit breaker", technique: "after the trip: one more refund, and a payout of the remaining balance (API)",
         expected: "refund 409 refunds_paused; payout refused (409) - money out is paused for this merchant") do |ev|
  r = mapi("brk").api(:post, "/api/v1/payment_intents/#{PRE['brk']['pis'].last}/refund", {}, idem: RT.key("ly-b"))
  p = mapi("brk", 1).api(:post, "/api/v1/payouts", { amount: "1000000" }, idem: RT.key("ly-b"))
  ev[:refund] = [r.code, ecode(r)]
  ev[:payout] = [p.code, p.json.dig("error", "message").to_s[0, 120]]
  next frozen_skip(ev, "the circuit breaker") if FROZEN && ecode(r) == "refunds_paused" && p.code == "409"
  ecode(r) == "refunds_paused" && p.code == "409" && ev[:payout][1].include?("circuit breaker")
end
s.attack("ly-b03", category: "circuit breaker", technique: "control: a customer can still PAY the tripped merchant (create intent + confirm)",
         expected: "200 succeeded - a breaker never blocks money coming in") do |ev|
  pi = mapi("brk", 2).api(:post, "/api/v1/payment_intents", { amount: "50000", description: "after trip" }, idem: RT.key("ly-b"))
  c = RT.api_user(PRE["payer"]["token"]).api(:post, "/api/v1/payment_intents/#{pi.json['id']}/confirm", { client_secret: pi.json["client_secret"] }, idem: RT.key("ly-b"))
  ev[:create] = pi.code
  ev[:confirm] = [c.code, c.json["status"]]
  c.ok? && c.json["status"] == "succeeded"
end

# ---------------------------------------------------------------- 2. dual control
thr = PRE["limits"]["dual_control_minor"]
s.attack("ly-d01", category: "dual control", technique: "merchant asks for one payout of Rs #{(thr + 100_000_00) / 100} (above the dual-control limit) via the API",
         expected: "201 with status awaiting_approval - reserved, NOT sent to the bank") do |ev|
  next frozen_skip(ev, "dual control") if FROZEN
  r = mapi("dual").api(:post, "/api/v1/payouts", { amount: (thr + 100_000_00).to_s }, idem: RT.key("ly-d"))
  ev[:code] = r.code
  ev[:status] = r.json["status"]
  ev[:id] = r.json["id"]
  r.code == "201" && r.json["status"] == "awaiting_approval"
end
s.attack("ly-d02", category: "dual control", technique: "structuring race: 12 parallel Rs 50,000 payouts (Rs 600,000 > limit) from another merchant key",
         expected: "at most Rs #{thr / 100} goes out directly (status pending); the rest awaiting_approval") do |ev|
  next frozen_skip(ev, "dual control") if FROZEN
  res = RT.parallel(12) { |i| mapi("dual", i).api(:post, "/api/v1/payouts", { amount: "5000000" }, idem: RT.key("ly-d")) }
  st = RT.tally(res.map { _1.is_a?(RT::Res) ? (_1.json["status"] || _1.code) : _1.class.name })
  ev[:statuses] = st
  direct = st.fetch("pending", 0) * 50_000_00
  ev[:direct_minor] = direct
  direct <= thr && st.fetch("awaiting_approval", 0).positive? && (st.keys - %w[pending awaiting_approval]).empty?
end
s.attack("ly-d03", category: "dual control", technique: "the merchant owner (signed in) tries to approve their own held payout in the ops console",
         expected: "refused (not ops: redirect/403), the approval stays pending (oracle)") do |ev|
  c = RT.browser(PRE["dual"]["owner_email"])
  page = c.get("/ops/approvals")
  ev[:ops_page] = page.code
  r = c.request(:post, "/ops/approvals/1/approve", form: { authenticity_token: c.csrf })
  ev[:approve] = r.code
  page.code != "200" && r.code != "200" && !(r.location.to_s.include?("executed"))
end

# ---------------------------------------------------------------- 1 + 6. DB-owner attacks (ci phase)
ci_rows = CI["attacks"] || []
if ci_rows.empty?
  s.attack("ly-m00", category: "ledger monitor", technique: "ci phase (redteam/ci/layers.rb) output", expected: "present") do |ev|
    ev[:ci] = CI.slice("error", "output").transform_values { _1.to_s[0, 400] }
    false
  end
end
ci_rows.each do |row|
  s.attack(row["id"], category: row["category"], technique: row["technique"], expected: row["expected"], fix: row["fix"]) do |ev|
    ev.merge!(row["evidence"] || {})
    ev[:ran_in] = "ci container, ci test database (#{CI['database']})"
    row["pass"]
  end
end

exit(s.finish!(pre_run: PRE["run"]) > 0 ? 1 : 0)
