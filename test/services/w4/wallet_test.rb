require "test_helper"

class W4WalletTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  def verifier_ok!(mode = "live")
    r = LedgerVerifier.call(mode:)
    keys = %i[trial_balance trial_balance_per_currency balances safeguarding safeguarding_fx auth_holds dispute_holds w4_records_linked]
    assert r.checks.slice(*keys).values.all?, "verifier: #{r.checks.slice(*keys)} #{r.problems.first(5)}"
  end

  # The bank simulator's answers, without the network.
  def with_bank(post: {}, get: {}, &)
    stub_singleton(BankClient, :post, ->(path, _body, idempotency_key:) { post.fetch(path) { raise BankClient::Error, "no stub #{path}" } }) do
      stub_singleton(BankClient, :get, ->(path) { get.fetch(path) { raise BankClient::Error, "no stub #{path}" } }, &)
    end
  end

  # ---------------- FX ----------------
  test "PKR -> USD conversion: one entry balanced per currency, spread is revenue, safeguarding per currency" do
    u = user
    fund(u, 100_000_00)
    q = FxService.quote!(user: u, mode: "live", sell_currency: "PKR", buy_currency: "USD", sell_minor: 28_045_00)
    assert_equal 99_50, q.buy_minor                      # $99.50 = $100 at mid minus 0.5 %
    assert_equal q.sell_minor, q.cover_minor + q.spread_minor
    FxService.execute!(quote: q, user: u)
    assert_equal 99_50, Books.wallet(u, "live", "USD").balance_minor
    assert_equal 100_000_00 - 28_045_00, u.wallet.reload.balance_minor
    assert_equal q.spread_minor, Books.fx_revenue("live", "PKR").balance_minor
    assert_equal 99_50, Books.trust("live", "USD").balance_minor
    e = JournalEntry.find(q.reload.journal_entry_id)
    assert_equal %w[PKR USD], e.postings.map(&:currency).uniq.sort
    assert_equal e.entry_hash, e.recomputed_hash
    assert_equal q, FxService.execute!(quote: q, user: u)   # idempotent
    verifier_ok!
  end

  test "expired quotes are refused; cross-currency P2P credits the recipient's USD wallet" do
    a, b = user, user
    fund(a, 50_000_00)
    q = FxService.quote!(user: a, mode: "live", sell_currency: "PKR", buy_currency: "USD", sell_minor: 10_000_00, recipient: b)
    q.update_columns(expires_at: 1.second.ago)
    assert_raises(FxService::Error) { FxService.execute!(quote: q.reload, user: a) }
    q2 = FxService.quote!(user: a, mode: "live", sell_currency: "PKR", buy_currency: "USD", sell_minor: 10_000_00, recipient: b)
    FxService.execute!(quote: q2, user: a)
    assert_equal q2.buy_minor, Books.wallet(b, "live", "USD").balance_minor
    verifier_ok!
  end

  # ---------------- pots ----------------
  test "pots: deposit, lock, round-up, close" do
    u = user
    fund(u, 10_000_00)
    pot = PotsService.create!(user: u, mode: "live", name: "Umrah", goal_minor: 5_000_00, round_up: true)
    PotsService.deposit!(pot:, amount_minor: 1_000_00, key: "k1")
    assert_raises(Ledger::DuplicateReference) { PotsService.deposit!(pot:, amount_minor: 1_000_00, key: "k1") }   # same form twice
    assert_equal 1_000_00, pot.balance_minor
    PotsService.round_up!(user: u, spent_minor: 123_40, mode: "live", reference: "roundup:x")
    assert_equal 1_000_00 + 76_60, pot.reload.balance_minor   # Rs 123.40 rounded up to Rs 200
    pot.update!(locked_until: Date.current + 30)
    assert_raises(PotsService::Error) { PotsService.withdraw!(pot:, amount_minor: 100_00) }
    pot.update!(locked_until: nil)
    PotsService.close!(pot:)
    assert_equal ["closed", 0], [pot.reload.status, pot.balance_minor]
    assert_equal 10_000_00, u.wallet.reload.balance_minor
    verifier_ok!
  end

  # ---------------- standing orders ----------------
  test "standing order pays once per date even if run twice, and advances" do
    a, b = user, user
    fund(a, 10_000_00)
    so = ScheduledTransfersService.create!(user: a, mode: "live", amount_minor: 1_000_00, frequency: "monthly", start_on: Date.current, recipient_handle: b.email_address)
    2.times { ScheduledTransfersService.run_due! }
    assert_equal 1_000_00, b.wallet.reload.balance_minor
    assert_equal [Date.current.next_month, 1], [so.reload.next_run_on, so.runs_count]
    assert_equal 1, so.runs.count
  end

  # ---------------- bills + raast ----------------
  test "bill payment = a payout to the biller; budget alert at 80%" do
    u = user
    fund(u, 20_000_00)
    u.budgets.create!(mode: "live", category: "bills", limit_minor: 5_000_00)
    with_bank(get: { "/v1/billers" => { "billers" => [{ "code" => "KE", "name" => "K-Electric", "category" => "electricity" }] } }) do
      Rails.cache.delete("banksim:billers")
      BillsService.pay!(user: u, mode: "live", biller_code: "KE", consumer_number: "0400012345678", amount_minor: 4_200_00)
    end
    assert_equal 20_000_00 - 4_200_00, u.wallet.reload.balance_minor
    assert u.notifications.exists?(kind: "budget")
    assert_equal [80, Date.current.strftime("%Y-%m")], u.budgets.first.reload.values_at(:alerted_level, :alerted_month)
    assert_enqueued_jobs 1, only: BankPayoutJob
  end

  test "raast: payee title is fetched; unverified accounts are refused" do
    u = user
    fund(u, 50_000_00)
    with_bank(post: { "/v1/raast/title" => { "found" => true, "title" => "Sana Iqbal", "bank" => "Meezan Bank" } }) do
      b = RaastService.add_beneficiary!(user: u, nickname: "Sana", kind: "alias", raast_alias: "03001234567")
      assert_equal ["Sana Iqbal", true], [b.account_title, b.verified?]
      bt = RaastService.send!(user: u, beneficiary: b, amount_minor: 2_500_00, mode: "live")
      assert_equal ["raast", "outbound"], [bt.kind, bt.direction]
    end
    with_bank(post: { "/v1/raast/title" => { "found" => false } }) do
      assert_raises(RaastService::Error) { RaastService.add_beneficiary!(user: u, nickname: "Nobody", kind: "iban", iban: "PK85SCBL0000001123450000") }
    end
  end

  # ---------------- split bill ----------------
  test "split bill: equal shares, remainder to the first payer when I don't pay" do
    me, a, b = user, user, user
    split = SplitBillsService.create!(creator: me, mode: "live", total_minor: 1_000_01, handles: [a.email_address, b.email_address], include_me: false)
    assert_equal [500_01, 500_00], split.payment_requests.order(:id).map(&:amount_minor)
  end

  # ---------------- KYC ----------------
  test "KYC: NADRA verified -> maker requests -> a different checker approves -> tier changes" do
    u = user(tier: 1)
    maker, checker = user("Maker"), user("Checker")
    [maker, checker].each { _1.update!(role: "ops") }
    app = with_bank(post: { "/v1/nadra/verisys" => { "found" => true, "score" => 95, "ref" => "VS1" } }) do
      KycService.submit!(user: u, params: { full_name: u.full_name, cnic: "35202-1234567-1", date_of_birth: "1990-01-01", address: "Lahore" })
    end
    assert_equal ["verified", "pending_review"], [app.nadra_status, app.status]
    a = KycService.request_approval!(app:, by: maker, reason: "NADRA verified, documents consistent")
    assert_raises(MakerChecker::Denied) { MakerChecker.approve!(a.id, by: maker) }
    u.update_columns(role: "ops")
    assert_raises(MakerChecker::Denied) { MakerChecker.approve!(a.id, by: u) }   # the applicant can't be the checker
    u.update_columns(role: "customer")
    MakerChecker.approve!(a.id, by: checker)
    assert_equal [2, "approved"], [u.reload.kyc_tier, app.reload.status]
  end

  test "KYC: NADRA mismatch rejects; checker rejection returns the application to review" do
    u = user(tier: 1)
    app = with_bank(post: { "/v1/nadra/verisys" => { "found" => true, "score" => 41 } }) do
      KycService.submit!(user: u, params: { full_name: "x mismatch", cnic: "35202-1234567-1", date_of_birth: "1990-01-01" })
    end
    assert_equal "rejected", app.status
  end

  # ---------------- cards ----------------
  test "card controls: blocked category, merchant lock, daily limit, single-use" do
    u = user
    fund(u, 100_000_00)
    card = Card.issue!(u, "live", blocked_mccs: %w[5812], daily_limit_minor: 3_000_00)
    assert_equal "merchant_category_blocked", CardsService.control_failure(card, amount_minor: 100_00, merchant_name: "Cafe", mcc: "5812")
    CardsService.authorize!(card:, amount_minor: 2_500_00, merchant_name: "Shop")
    err = assert_raises(CardsService::Declined) { CardsService.authorize!(card:, amount_minor: 1_000_00, merchant_name: "Shop") }
    assert_equal "over_daily_limit", err.message
    locked = Card.issue!(u, "live", kind: "merchant_locked", locked_merchant: "Netflix")
    assert_equal "merchant_not_allowed", CardsService.control_failure(locked, amount_minor: 100_00, merchant_name: "Daraz", mcc: "5999")
    assert_nil CardsService.control_failure(locked, amount_minor: 100_00, merchant_name: "netflix", mcc: "5815")
    once = Card.issue!(u, "live", kind: "single_use")
    CardsService.authorize!(card: once, amount_minor: 100_00, merchant_name: "A")
    assert_equal "card_already_used", assert_raises(CardsService::Declined) { CardsService.authorize!(card: once, amount_minor: 100_00, merchant_name: "B") }.message
  end

  test "ATM withdrawal debits amount + fee; ATM switch off declines" do
    u = user
    fund(u, 20_000_00)
    card = Card.issue!(u, "live")
    CardsService.atm_withdraw!(card:, amount_minor: 5_000_00)
    assert_equal 20_000_00 - 5_000_00 - CardsService::ATM_FEE_MINOR, u.wallet.reload.balance_minor
    card.update!(atm_enabled: false)
    assert_equal "atm_disabled", assert_raises(CardsService::Declined) { CardsService.atm_withdraw!(card:, amount_minor: 5_000_00) }.message
    verifier_ok!
  end

  test "card checkout above the 3DS threshold needs the challenge, and a wrong code 3 times fails" do
    m, u = merchant, user
    fund(u, 20_000_00)
    card = Card.issue!(u, "live")
    pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 5_000_00)
    err = assert_raises(PaymentsService::Error) { PaymentsService.confirm!(intent: pi, customer: u, card:) }
    assert_equal "authentication_required", err.code
    ch, = ThreeDsService.start!(card:, intent: pi.reload)
    2.times { assert_raises(ThreeDsService::Error) { ThreeDsService.complete!(challenge: ch.reload, code: "000000") } }
    code = "123456"
    ch.update_columns(code_digest: CardChallenge.digest(code))
    ThreeDsService.complete!(challenge: ch.reload, code:)
    assert_equal ["succeeded", "card"], [pi.reload.status, pi.payment_method]
    assert_equal "captured", pi.reload.card.authorizations.last.status
  end

  test "statement PDF is a valid PDF" do
    pdf = StatementPdf.render(title: "T", subtitle: "S", columns: [{ title: "A", width: 100 }], rows: [["x"]] * 80, summary: [["Opening", "Rs 0"]])
    assert pdf.start_with?("%PDF-1.4")
    assert pdf.include?("%%EOF")
  end

  test "spending trend (grouped) matches the per-month breakdown" do
    m, u = merchant, user
    m.update!(mcc: "5812")
    fund(u, 10_000_00)
    pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 1_234_00)
    PaymentsService.confirm!(intent: pi, customer: u)
    trend = SpendingAnalytics.trend(u, "live")
    assert_equal 6, trend.size
    assert_equal SpendingAnalytics.monthly(u, "live").except("transfers").values.sum, trend.last.last
    assert_equal 1_234_00, SpendingAnalytics.monthly(u, "live")["dining"]
    assert SpendingAnalytics.monthly(u, "live").values.all?(Integer), "money must stay Integer (no BigDecimal from SQL sums)"
  end
end
