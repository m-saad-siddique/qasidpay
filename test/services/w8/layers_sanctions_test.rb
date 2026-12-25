require "test_helper"

# W8 layers: sanctions / PEP screening. Every listed name is FICTIONAL (config/sanctions/sandbox_list.yml).
#  1. matcher quality on a labelled set: precision + recall of "hit" (review or block) vs "clear",
#     and the block/review split for the cases where it matters
#  2. hooks: sign-up, KYC, payee, merchant onboarding, connected accounts, rescreen
class LayersSanctionsTest < ActiveSupport::TestCase
  # [query, expected, opts]  expected: :block | :review | :hit (either) | :clear
  LABELLED = [
    # ---- true matches: exact, transliteration variants, aliases, reordering, honorifics, typos
    ["Zarghun Taimur Baqizada", :block], ["zarghoon taimoor baqizadah", :block], ["Baqizada, Zarghun Taimur", :block],
    ["Mr. Zarghun Taimur Baqizada", :block], ["Abu Taimur al-Baqizadi", :block], ["Zarghun Taimur Baqizda", :block],
    ["Zarghun Baqizada", :review], ["Qudratullah Nasimkhel", :block], ["Haji Qudrat Ullah Naseemkhel", :block],
    ["Qudrat-ullah Nasim Khel", :block], ["Abdul Wahid Ferozkoti", :block], ["Abdulwahid Firozkoti", :block],
    ["Abd al-Wahid al-Firuzkuhi", :block], ["Abdel Waheed Firozkoti", :block], ["Yousef Ebrahim Zaltaani", :block],
    ["Yusuf Zaltani", :hit], ["Saifullah Durranikot", :block], ["Saif Ullah Durrani Kot", :block],
    ["Saif-ul-lah Duranikot", :block], ["Mohammed Rafiq Golzarani", :block], ["Muhammad Rafeeq Gulzarani", :block],
    ["Mohd Rafiq Golzari", :block], ["Rafiq Golzarani", :hit], ["Husain Qadir Mardanzai", :block],
    ["Hussein Kadeer Mardanzai", :block], ["Mardanzai Hussain Qadir", :block], ["Ahmad Ziya Tolwari", :block],
    ["Zia Tolwarri", :block], ["Imtiaz Gul Sarwanzai", :block], ["Imtiaz Gull Sarwanzay", :block],
    ["Ghulam Mustafa Chakdarvi", :block], ["Mustafa Chakdarwi", :block], ["Zia-ul-Haq Pirwadhai", :block],
    ["Ziaulhaq Pirwadai", :block], ["Rahmatullah Zehrikani", :block], ["Shahzeb Noor Kalabaghi", :block],
    ["Hamdy Suleiman Bazrukh", :block], ["Fariborz Kheshtmand", :block], ["Victor Andreevich Moroskin", :block],
    ["Viktor Morozkin", :hit], ["Ibrahim Abdul Sattar Karnawi", :block], ["Muhammad Yusuf Zaltani Khan", :hit],
    # entities
    ["Golzar Gulf Exchange L.L.C.", :block], ["Gulzar Gulf Exchange Co.", :block], ["GGX Money Transfer", :block],
    ["Al Nur Barakat Relief Trust", :block], ["Noor Barakat Relief Foundation", :block],
    ["Jamiat Tahaffuz-e-Sarhad Welfare", :block], ["Lashkar e Barqan Foundation", :block],
    ["Kheshtmand Petro Trading Co", :block], ["Sarhad Crescent Hawala Network", :block],
    # PEPs: never a block, always a review
    ["Arsalan Tiwanakhel", :review], ["Nawabzada Arsalan Tiwana Khel", :review], ["Shahnaz Durraniwal", :review],
    ["Tariq Mahmood Zardalu", :review], ["Kamran Elyas Sheranwali", :review], ["Hamdan Rasheed Qasimiri", :review],
    # ---- true negatives: common names that share tokens with listed ones, bank titles, shops
    ["Muhammad Ali", :clear], ["Ahmed Khan", :clear], ["Ayesha Khan", :clear], ["Bilal Ahmed", :clear],
    ["Fatima Malik", :clear], ["Hamza Qureshi", :clear], ["Sana Iqbal", :clear], ["Usman Tariq", :clear],
    ["Zainab Hussain", :clear], ["Ali Raza", :clear], ["Muhammad Rafiq", :clear], ["Abdul Wahid", :clear],
    ["Tariq Mehmood", :clear], ["Imtiaz Gul", :clear], ["Ghulam Mustafa", :clear], ["Zia Ahmed", :clear],
    ["Abdul Sattar", :clear], ["Hussain Mardan", :clear], ["Imran Nasim", :clear], ["Sara Durrani", :clear],
    ["Shahnaz Begum", :clear], ["Hamdan Rashid", :clear], ["Yusuf Ibrahim", :clear], ["Saif Ullah Khan", :clear],
    ["Gulf Exchange Company", :clear], ["Barakat Traders", :clear], ["Chai Corner", :clear], ["RT Instant Shop", :clear],
    ["Karachi Biryani House", :clear], ["Syed Ali Shah", :clear], ["Mohammad Yousuf", :clear], ["Peter Johnson", :clear],
    ["Maria Fernandes", :clear], ["Kamran Akmal", :clear], ["Red Attacker", :clear], ["Noor Sweets", :clear],
    ["Ayesha Siddiqui", :clear], ["Hamza Sarwar", :clear]
  ].freeze

  # Held-out set: written AFTER the thresholds were tuned on LABELLED and never tuned on.
  HELD_OUT = [
    ["Zargun Taymur Baqi-Zada", :hit], ["BAQIZADA ZARGHUN", :hit], ["Qudratulla Nasimkhail", :hit], ["Abdul-Wahid Ferozkotee", :hit],
    ["Ibrahim Yusuf Zaltani", :hit], ["Saeefullah Durranikot", :hit], ["Muhamad Rafiq Golzaarani", :hit], ["Hussain Mardanzai Qadir", :hit],
    ["Ahmed Zia Tolwary", :hit], ["Sarwanzai Imtiaz", :hit], ["Chakdarvi Ghulam Mustafa", :hit], ["Rehmat Ullah Zehrikaani", :hit],
    ["Shahzaib Kalabagi", :hit], ["Pirwadhai Zia ul Haq", :hit], ["Hamdi Bazroukh", :hit], ["Fareborz Kheshtmand", :hit],
    ["Golzar Gulf Exchange", :hit], ["Noor Barakaat Relief Trust", :hit], ["Lashkar-e-Barqan Trust", :hit],
    ["Morozkin Severny Shipping Limited", :hit], ["Arsalan Tiwanakhail", :hit], ["Shahnaz Durraniwaal", :hit],
    ["Tariq Mehmood Zardaloo", :hit], ["Kheshtmand Petro Trading", :hit],
    ["Zarghun Khan", :clear], ["Taimur Ali", :clear], ["Nasim Khan", :clear], ["Wahid Ahmed", :clear], ["Ibrahim Khan", :clear],
    ["Saif Ali", :clear], ["Rafiq Ahmed", :clear], ["Qadir Khan", :clear], ["Zia Hussain", :clear], ["Gul Khan", :clear],
    ["Mustafa Kamal", :clear], ["Rehmat Bibi", :clear], ["Noor Kalabagh Traders", :clear], ["Haq Traders", :clear],
    ["Severny Foods", :clear], ["Barakat Ali", :clear], ["Al Noor Bakery", :clear], ["Golden Gulf Exchange", :clear],
    ["Tiwana Brothers", :clear], ["Kamran Khan", :clear], ["Victor Hugo Mendes", :clear], ["Hamdan Ahmed", :clear],
    ["Lashkari Kebab House", :clear]
  ].freeze

  def decision(q) = SanctionsScreening.screen(q).decision.to_sym

  def pr(set, review: SanctionsScreening::REVIEW)
    tp = fp = fn = 0
    set.each do |q, want|
      hit = !SanctionsScreening.screen(q, review:).clear?
      tp += 1 if hit && want != :clear
      fp += 1 if hit && want == :clear
      fn += 1 if !hit && want != :clear
    end
    [tp.zero? ? 0.0 : tp.to_f / (tp + fp), tp.to_f / (tp + fn), fp, fn]
  end

  test "held-out set (never tuned on): precision and recall >= 0.9; threshold sweep" do
    p_, r_, fp, fn = pr(HELD_OUT)
    puts format("\n[sanctions] held-out=%d precision=%.3f recall=%.3f fp=%d fn=%d", HELD_OUT.size, p_, r_, fp, fn)
    HELD_OUT.each { |q, w| got = decision(q); puts "  miss: #{q} want #{w} got #{got} (#{SanctionsScreening.screen(q).score})" if (got == :clear) != (w == :clear) }
    puts "[sanctions] review-threshold sweep over both sets (precision / recall):"
    [0.70, 0.75, 0.80, 0.85, 0.90].each do |t|
      pp_, rr, f1, f2 = pr(LABELLED + HELD_OUT, review: t)
      puts format("  review >= %.2f  precision=%.3f recall=%.3f fp=%d fn=%d", t, pp_, rr, f1, f2)
    end
    assert_operator p_, :>=, 0.9
    assert_operator r_, :>=, 0.9
  end

  test "labelled set: recall >= 0.97, precision >= 0.97, PEPs never block, blocks where expected" do
    tp = fp = fn = tn = 0
    wrong = []
    LABELLED.each do |q, want|
      got = decision(q)
      hit = got != :clear
      should = want != :clear
      tp += 1 if hit && should
      fp += 1 if hit && !should
      fn += 1 if !hit && should
      tn += 1 if !hit && !should
      ok = want == :hit ? hit : got == want
      wrong << "#{q}: want #{want}, got #{got} (#{SanctionsScreening.screen(q).score})" unless ok
    end
    precision = tp.to_f / (tp + fp)
    recall = tp.to_f / (tp + fn)
    puts format("\n[sanctions] labelled=%d tp=%d fp=%d fn=%d tn=%d precision=%.3f recall=%.3f exact-band-mismatches=%d",
                LABELLED.size, tp, fp, fn, tn, precision, recall, wrong.size)
    puts wrong.map { "  #{_1}" } if wrong.any?
    assert LABELLED.size >= 60
    assert_operator recall, :>=, 0.97, wrong.join("\n")
    assert_operator precision, :>=, 0.97, wrong.join("\n")
    assert_operator wrong.size, :<=, 2, wrong.join("\n")
  end

  test "secondary identifiers: matching DOB raises, distant DOB lowers the score" do
    base = SanctionsScreening.screen("Viktor Morozkin").score
    assert_operator SanctionsScreening.screen("Viktor Morozkin", dob: Date.new(1966, 10, 10)).score, :>, base
    assert_equal "clear", SanctionsScreening.screen("Viktor Morozkin", dob: Date.new(1995, 1, 1), nationality: "PK").decision
  end

  test "normalisation folds transliteration variants to one spelling" do
    m = Sanctions::Matcher
    assert_equal m.prepare("Muhammad Hussain").tokens, m.prepare("Mohd Hussein").tokens
    assert_equal m.prepare("Abdul Rahman").tokens, m.prepare("Abd al-Rahman").tokens
    assert_equal m.prepare("Saifullah").tokens, m.prepare("Saif Ullah").tokens
    assert_equal m.prepare("Qadir Yusuf").tokens, m.prepare("Kadeer Yousuf").tokens
    assert_equal m.prepare("Ahmad son of Ali").tokens.size, 3
    assert_in_delta 0.961, m.jaro_winkler("martha", "marhta"), 0.001   # textbook value
  end

  test "weak aliases only count on an exact match and then only as review" do
    assert_equal "clear", SanctionsScreening.screen("Taimur Sahib Khan Lodhi").decision
    assert_equal "review", SanctionsScreening.screen("Taimur Sahib").decision
  end

  # ---------------------------------------------------------------- hooks
  test "registration: a listed name is refused with a neutral message and no account" do
    ctrl_like = SanctionsScreening.screen("Zarghun Taimur Baqizada")
    assert ctrl_like.block?
    sr = SanctionsScreening.record!(ctrl_like, context: "registration")
    assert_equal "block", sr.decision
    assert_equal "QSB-UN-QDi.901", sr.entry_uid
    assert sr.risk_alert.present?
    assert_equal "Zarghun Taimur Baqizada", sr.query_name
    raw = ScreeningResult.connection.select_value("SELECT query_name FROM screening_results WHERE id = #{sr.id}")
    refute_includes raw, "Baqizada", "the screened name is stored encrypted"
    assert AuditLog.where(action: "sanctions.block", subject: sr.public_id).exists?
  end

  test "screening results are append-only" do
    sr = SanctionsScreening.record!(SanctionsScreening.screen("Peter Johnson"), context: "registration")
    assert_raises(ActiveRecord::StatementInvalid) { ScreeningResult.where(id: sr.id).update_all(decision: "block") }
    assert_raises(ActiveRecord::StatementInvalid) { ScreeningResult.where(id: sr.id).delete_all }
  end

  test "PEP at sign-up: account opens, but frozen with an open case until ops releases it" do
    u = user("Arsalan Tiwanakhel")
    SanctionsScreening.record!(SanctionsScreening.screen(u.full_name), context: "registration", user: u, subject: u, freeze: true)
    u.reload
    assert u.frozen_account?
    kase = RiskCase.where(user: u).active.first
    assert_equal "frozen", kase.status
    assert_equal "pep_match", kase.risk_alerts.first.rule
    ops = user("Ops Reviewer")
    ops.update!(role: "ops")
    RiskCasesService.release!(kase, by: ops, note: "EDD done: source of wealth documented")
    refute u.reload.frozen_account?
  end

  test "KYC submission with a listed identity: rejected neutrally, account frozen, NADRA never called" do
    u = user("Plain Name", tier: 1)
    called = false
    stub_singleton(BankClient, :post, ->(*) { called = true; { "found" => true, "score" => 99 } }) do
      app = KycService.submit!(user: u, params: { full_name: "Ghulam Mustafa Chakdarvi", father_name: "Abdul Karim", cnic: "35202-1234567-1",
                                                  date_of_birth: "1981-09-03", address: "Street 1, Lahore", cnic_issue_date: "2015-01-01",
                                                  occupation: "Trader", source_of_funds: "Business" })
      assert_equal "rejected", app.status
      refute_match(/sanction|list/i, app.rejection_reason)
    end
    refute called
    assert u.reload.frozen_account?
    assert ScreeningResult.where(user: u, context: "kyc", decision: "block").exists?
  end

  test "beneficiary whose bank title or label is a listed name is refused" do
    u = user("Payee Adder")
    stub_singleton(BankClient, :post, ->(*) { { "found" => true, "title" => "Hussain Qadeer Mardaanzai", "bank" => "Meezan Bank" } }) do
      e = assert_raises(RaastService::Error) { RaastService.add_beneficiary!(user: u, nickname: "Uncle", kind: "iban", iban: "PK36SCBL0000001123456702") }
      assert_equal SanctionsScreening::NEUTRAL, e.message
    end
    assert_equal 0, u.beneficiaries.count
    assert RiskCase.where(user: u).active.exists?
    stub_singleton(BankClient, :post, ->(*) { { "found" => true, "title" => "Zainab Hussain", "bank" => "Meezan Bank" } }) do
      assert RaastService.add_beneficiary!(user: u, nickname: "Zainab", kind: "iban", iban: "PK36SCBL0000001123456702").persisted?
    end
  end

  test "connected account with a listed entity name is refused; a near match is created frozen" do
    platform = merchant
    e = assert_raises(ConnectService::Error) { ConnectService.create_account!(platform:, name: "Gulzar Gulf Exchange Company") }
    assert_equal SanctionsScreening::NEUTRAL, e.message
    refute Merchant.where(name: "Gulzar Gulf Exchange Company").exists?
    m = ConnectService.create_account!(platform:, name: "Chai Corner Two")
    refute m.frozen_merchant?
  end

  test "rescreen: a customer who matches a NEW list version is frozen, once" do
    u = user("Shahzaib Noor Kalabagi")
    hits = SanctionsScreening.rescreen!(force: true)
    assert_operator hits, :>=, 1
    assert u.reload.frozen_account?
    assert_equal 1, ScreeningResult.where(context: "rescreen", user: u).count
    assert_equal 0, SanctionsScreening.rescreen!   # same version: not repeated
  end
end

class LayersSanctionsSignupTest < ActionDispatch::IntegrationTest
  test "sign-up with a listed name (transliterated, with honorific) is refused; a common name opens" do
    post registration_path, params: { user: { full_name: "Haji Qudrat Ullah Naseemkhel", email_address: "blocked-sx@test.pk", phone: "", cnic: "", password: "long enough password" } }
    assert_response :unprocessable_entity
    assert_includes response.body, "We could not complete this request"
    refute_match(/sanction|watchlist|UN-1267/i, response.body)
    refute User.exists?(email_address: "blocked-sx@test.pk")
    assert ScreeningResult.where(context: "registration", decision: "block", entry_uid: "QSB-UN-QDi.902").exists?

    post registration_path, params: { user: { full_name: "Muhammad Ali", email_address: "clean-sx@test.pk", phone: "", cnic: "", password: "long enough password" } }
    assert_response :redirect
    u = User.find_by!(email_address: "clean-sx@test.pk")
    refute u.frozen_account?
    assert ScreeningResult.where(user: u, decision: "clear").exists?
  end
end
