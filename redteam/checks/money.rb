# W8 money suite: GROUND TRUTH, run inside web after redteam/suites/money.rb.
# bin/redteam prepends RT_PRE (the setup from money.pre.rb) and RT_SUITE (the attacker's
# results). Every check reads the database, never the attacker's view. Prints one JSON line.
MODE = "test"
P = RT_PRE.fetch("people")
CHECKS = {}
def user(k) = User.find(P.fetch(k.to_s).fetch("id"))
def bal(k) = user(k).wallet(MODE).reload.balance_minor
def sent(k) = Transfer.where(sender_id: P[k.to_s]["id"], mode: MODE, status: "completed")
def pi(id) = PaymentIntent.find_by!(public_id: id)
def check(id, ok, **facts) = CHECKS[id] = { ok: !!ok, **facts }
def safe(id)
  yield
rescue => e
  CHECKS[id] = { ok: false, error: "#{e.class}: #{e.message}"[0, 300] }
end

safe("ds-01") { check("ds-01", sent(:ds01).count == 5 && bal(:ds01).zero?, transfers: sent(:ds01).count, balance: bal(:ds01)) }
safe("ds-02") { check("ds-02", sent(:ds02).count == 5 && bal(:ds02).zero?, transfers: sent(:ds02).count, balance: bal(:ds02)) }
safe("ds-02b") { check("ds-02b", sent(:ds02b).count == 1 && bal(:ds02b) == 400_00, transfers: sent(:ds02b).count, balance: bal(:ds02b)) }
safe("ds-02c") { check("ds-02c", sent(:ds02c).count.zero? && bal(:ds02c) == 50_000_00, transfers: sent(:ds02c).count) }
safe("ds-03") do
  n = PaymentIntent.where(customer_id: P["ds03"]["id"], mode: MODE, status: "succeeded").count
  check("ds-03", n == 5 && bal(:ds03).zero?, payments: n, balance: bal(:ds03))
end
safe("ds-04") do
  r = PaymentRequest.find_by!(token: RT_PRE["request_token"])
  check("ds-04", r.status == "paid" && sent(:ds04).count == 1 && bal(:ds04) == 400_00, status: r.status, transfers: sent(:ds04).count, balance: bal(:ds04))
end
safe("ds-05") do
  r = PaymentRequest.find_by!(token: RT_PRE["split_token"])
  check("ds-05", r.status == "paid" && sent(:ds05).count == 1 && bal(:ds05) == 400_00, status: r.status, transfers: sent(:ds05).count)
end
safe("ds-06") do
  pot = Pot.find_by!(public_id: RT_PRE["pot"])
  outs = JournalEntry.where(mode: MODE).where("reference LIKE ?", "pot:#{pot.public_id}:out:%").count
  check("ds-06", outs == 5 && pot.account.reload.balance_minor.zero? && bal(:ds06) == 500_00, withdrawals: outs, pot: pot.account.balance_minor, wallet: bal(:ds06))
end
safe("ds-06b") do
  pots = Pot.where(public_id: RT_PRE["race_pots"]).to_a
  stuck = pots.select { _1.status == "closed" && _1.account.reload.balance_minor != 0 }
  total = bal(:ds06b) + pots.sum { _1.account.reload.balance_minor }
  check("ds-06b", stuck.empty? && total == 2_000_00, closed: pots.count { _1.status == "closed" }, money_in_closed_pots: stuck.sum { _1.account.balance_minor }, wallet_plus_pots: total)
end
safe("ds-07") do
  card = Card.find(RT_PRE["ds07_card"])
  held = card.authorizations.where(status: %w[held captured]).sum(:amount_minor)
  check("ds-07", held <= 500_00 && held + bal(:ds07) == 500_00, approved: card.authorizations.where(status: "held").count, held:, wallet: bal(:ds07), card_status: card.status)
end
safe("ds-07b") do
  a = CardAuthorization.find_by!(public_id: RT_PRE["ds07b_auth"])
  finals = JournalEntry.where(mode: MODE, reference: "card:#{a.public_id}:final").count
  exp = a.status == "captured" ? 200_00 : 500_00
  check("ds-07b", finals == 1 && %w[captured voided].include?(a.status) && bal(:ds07b) == exp, status: a.status, final_entries: finals, wallet: bal(:ds07b))
end
safe("ds-08") do
  q = FxQuote.find_by!(public_id: RT_PRE["fx_quote"])
  n = JournalEntry.where(mode: MODE, reference: "fx:#{q.public_id}").count
  usd = Books.wallet(user(:ds08), MODE, "USD").reload.balance_minor
  check("ds-08", n == 1 && bal(:ds08).zero? && usd == q.buy_minor, status: q.status, entries: n, pkr: bal(:ds08), usd:)
end
safe("ds-08b") do
  used = FxQuote.where(public_id: RT_PRE["fx_quotes_b"], status: "used").count
  check("ds-08b", used == 2 && bal(:ds08b) == 100_00, used:, pkr: bal(:ds08b))
end
safe("ds-09") do
  m = Merchant.find(RT_PRE["merchants"]["payout"]["id"])
  n = BankTransfer.where(merchant: m, mode: MODE, direction: "outbound").count
  left = m.pending_account(MODE).current_balance_minor
  if RT_PRE["money_out_frozen"]
    check("ds-09", n.zero? && left == 1_000_00, frozen: true, payouts: n, available: left)   # the freeze held: nothing left
  else
    check("ds-09", n == 10 && left.zero?, payouts: n, available: left)
  end
end
safe("ds-10") do
  p = pi(RT_PRE["ds10_pi"])
  refunded = p.refunds.sum(:amount_minor)
  disputed = p.disputes.sum(:amount_minor)
  settles = JournalEntry.where(mode: MODE, reference: "settle:instant:#{p.public_id}").count
  check("ds-10", refunded + disputed <= p.amount_minor && settles == 1 && bal(:ds10) == refunded && [refunded, disputed].count(&:positive?) == 1,
        refunded:, disputed:, settlements: settles, customer_wallet: bal(:ds10))
end
safe("ds-11") do
  p = pi(RT_PRE["ds11_pi"])
  check("ds-11", p.refunds.count == 33 && p.refunded_minor == 99_000 && p.refunds.sum(:amount_minor) == p.refunded_minor, refunds: p.refunds.count, refunded: p.refunded_minor)
end
safe("ds-12") do
  p = pi(RT_PRE["ds12"]["pi"])
  n = JournalEntry.where(mode: MODE, reference: "payment:#{p.public_id}").count
  exp = 400_00 - (pi(RT_PRE["ds12b"]["pi"]).customer_id == P["ds12"]["id"] ? 100_00 : 0)
  check("ds-12", n == 1 && p.status == "succeeded" && p.customer_id == P["ds12"]["id"] && bal(:ds12) == exp,
        entries: n, wallet: bal(:ds12))
end
safe("ds-12b") do
  p = pi(RT_PRE["ds12b"]["pi"])
  charged = [bal(:ds12b) == 400_00, p.customer_id == P["ds12"]["id"]].count(true)
  n = JournalEntry.where(mode: MODE, reference: "payment:#{p.public_id}").count
  check("ds-12b", n == 1 && charged == 1, entries: n, customer: p.customer_id == P["ds12"]["id"] ? "ds12" : "ds12b", ds12b_wallet: bal(:ds12b))
end
safe("ds-13") do
  l = PaymentLink.find_by!(public_id: RT_PRE["link"])
  n = PaymentIntent.where(payment_link_id: l.id, status: "succeeded").count
  check("ds-13", l.uses_count == 3 && n == 3 && bal(:ds13) == 100_000_00 - 300_00, uses: l.uses_count, succeeded: n, link_status: l.status)
end

safe("id-01") { check("id-01", bal(:id01a) == 400_00 && bal(:id01b) == 400_00, a: bal(:id01a), b: bal(:id01b)) }
safe("id-03") { check("id-03", sent(:id03).count.zero? && bal(:id03) == 500_00, transfers: sent(:id03).count) }
safe("id-05") { check("id-05", sent(:id05).count == 1, transfers: sent(:id05).count) }
safe("am-01") { check("am-01", sent(:am).count.zero? && bal(:am) == 5_000_00, transfers: sent(:am).count, wallet: bal(:am)) }
safe("am-04") { check("am-04", sent(:amweb).count.zero?, transfers: sent(:amweb).count) }
safe("am-06") { check("am-06", FxQuote.where(user_id: P["amweb"]["id"]).count.zero?, quotes: FxQuote.where(user_id: P["amweb"]["id"]).count) }

safe("rd-01") do
  m = Merchant.find(RT_PRE["merchants"]["daily"]["id"])
  bad = PaymentIntent.where(merchant: m, mode: MODE).where("fee_minor * 10000 < amount_minor * ?", m.fee_bps).count
  check("rd-01", bad.zero?, intents_with_fee_below_exact: bad)
end
safe("rd-02") do
  u = user(:rd02)
  qs = FxQuote.where(user: u, status: "used")
  zero_spread = qs.where("sell_currency <> buy_currency AND spread_minor <= 0").count
  usd = Books.wallet(u, MODE, "USD").reload.balance_minor
  value_now = bal(:rd02) + (usd * FxService::MID_PKR["USD"]).floor   # at mid, generous to the attacker
  check("rd-02", zero_spread.zero? && value_now <= 10_000_00 && qs.count >= 2, quotes_used: qs.count, zero_spread:, pkr: bal(:rd02), usd:, value_at_mid: value_now)
end
safe("rd-03") do
  sp = SplitBill.where(creator_id: P["rd03"]["id"]).order(:id).last
  shares = sp ? sp.payment_requests.pluck(:amount_minor) : []
  check("rd-03", sp && shares.sum <= sp.total_minor && shares.all?(sp.total_minor / 3), total: sp&.total_minor, shares:)
end
safe("rd-04") do
  p = pi(RT_PRE["rd04_pi"])
  check("rd-04", p.refunds.count == 100 && p.refunded_minor == 100, refunds: p.refunds.count, refunded: p.refunded_minor, fee_kept: p.fee_minor)
end

safe("lim-01") { check("lim-01", sent(:lim01).count <= RiskEngine::VELOCITY_MAX, transfers: sent(:lim01).count, max: RiskEngine::VELOCITY_MAX) }
safe("lim-02") { s = sent(:lim02).sum(:amount_minor); check("lim-02", s <= 50_000_00, sent_today: s, transfers: sent(:lim02).count) }
safe("lim-02b") { s = sent(:lim02b).sum(:amount_minor); check("lim-02b", s == 50_000_00, sent_today: s) }
safe("lim-03") { check("lim-03", bal(:lim03r) <= 200_000_00, recipient: bal(:lim03r)) }
safe("lim-04") do
  c = Card.find(RT_PRE["lim04_card"])
  check("lim-04", c.spent_today_minor <= 300_00 && bal(:lim04) + c.spent_today_minor == 10_000_00, spent_today: c.spent_today_minor, wallet: bal(:lim04))
end
safe("lim-05") do
  line = CreditLine.find_by(user: user(:lim05), mode: MODE)
  used = line&.receivable&.reload&.balance_minor.to_i
  check("lim-05", used <= 5_000_00 && bal(:lim05) == used, used:, wallet: bal(:lim05))
end

safe("wh") do
  w = RT_PRE["wh"]
  a, b, c, d = %w[a b_old c].map { BankTransfer.find_by!(public_id: w[_1]["bt"]) } + [BankTransfer.find_by!(public_id: w["d"]["bt"])]
  topups = ->(t) { JournalEntry.where(mode: MODE, reference: "bank:#{t.public_id}:complete").count }
  credited = bal(:wh)
  exp = a.amount_minor + c.amount_minor + (d.status == "completed" ? d.amount_minor : 0)
  check("wh", a.status == "completed" && topups.(a) == 1 && b.status == "pending" && topups.(b).zero? && c.status == "completed" &&
              %w[completed failed].include?(d.status) && topups.(d) == (d.status == "completed" ? 1 : 0) && credited == exp,
        a: a.status, b_old: b.status, c: c.status, d: d.status, wallet: credited, expected_wallet: exp)
end

safe("mr-01") do
  m = Merchant.find(RT_PRE["merchants"]["mr"]["id"])
  pis = PaymentIntent.where(public_id: RT_PRE["mr_pis"])
  over = pis.where("refunded_minor > amount_minor").count
  recv = m.receivable_account(MODE).reload.balance_minor
  limit = defined?(InstantSettlementService::REFUND_ADVANCE_LIMIT_MINOR) ? InstantSettlementService::REFUND_ADVANCE_LIMIT_MINOR : nil
  check("mr-01", over.zero? && limit && recv <= limit, refunded_payments: pis.where(status: "refunded").count, receivable: recv, limit:, over_refunded: over)
end
safe("mr-03") { check("mr-03", pi(RT_PRE["disputed_pi"]).refunds.count.zero?, refunds: pi(RT_PRE["disputed_pi"]).refunds.count) }

puts JSON.generate(ok: CHECKS.values.all? { _1[:ok] }, run: RT_PRE["run"], checks: CHECKS)
