require "test_helper"

class W4RiskTest < ActiveSupport::TestCase
  test "card testing: 5 declines in 10 minutes freeze the card and open a case" do
    u = user
    card = Card.issue!(u, "live", per_txn_limit_minor: 1_000_00)
    5.times { assert_raises(CardsService::Declined) { CardsService.authorize!(card:, amount_minor: 2_000_00, merchant_name: "Probe") } }
    assert_equal "frozen", card.reload.status
    alert = RiskAlert.find_by!(rule: "card_testing", user: u)
    assert alert.risk_case
    assert u.notifications.exists?(kind: "security")
  end

  test "account takeover: new device + new payee + large amount is blocked" do
    a, b = user, user
    fund(a, 100_000_00)
    a.devices.create!(token_digest: "old", label: "Chrome", created_at: 30.days.ago, last_seen_at: 1.day.ago)
    a.devices.create!(token_digest: "new", label: "curl", last_seen_at: Time.current)
    err = assert_raises(TransfersService::Rejected) { TransfersService.send_money!(sender: a, recipient_handle: b.email_address, amount_minor: 30_000_00) }
    assert_equal "risk_account_takeover", err.code
    assert RiskCase.where(user: a).active.exists?
  end

  test "shared device fingerprint across 3 accounts raises a review alert" do
    users = 3.times.map { user }
    users.each { _1.devices.create!(token_digest: SecureRandom.hex, label: "x", fingerprint: "fp1", last_seen_at: Time.current) }
    RiskEngine.assess_device(users.last.devices.last)
    assert RiskAlert.exists?(rule: "shared_device", user: users.last)
  end

  test "merchant risk score rises with disputes and opens an alert at 70+" do
    m, c = merchant(fee_bps: 0), user
    fund(c, 10_000_00)
    pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 1_000_00)
    PaymentsService.confirm!(intent: pi, customer: c)
    DisputesService.open!(intent: pi.reload, reason: "fraudulent")
    assert_operator RiskEngine.score_merchant!(m), :>=, 70
    assert RiskAlert.exists?(merchant: m, rule: "merchant_risk")
  end

  test "case actions: freeze blocks money out, STR needs a narrative, release unfreezes; nobody works their own case" do
    u, ops = user, user("Ops")
    ops.update!(role: "ops")
    fund(u, 10_000_00)
    kase = RiskCase.create!(user: u, title: "Test")
    RiskCasesService.freeze!(kase, by: ops, reason: "mule pattern")
    assert u.reload.frozen_account?
    assert_raises(TransfersService::Rejected) { TransfersService.send_money!(sender: u, recipient_handle: ops.email_address, amount_minor: 100_00) }
    assert_raises(RiskCasesService::Error) { RiskCasesService.file_str!(kase, by: ops, narrative: "short") }
    RiskCasesService.file_str!(kase, by: ops, narrative: "Rapid in-and-out transfers through 6 new payees within 1 hour.")
    assert_match(/\AFMU-STR-/, kase.reload.str_reference)
    refute u.notifications.where("title ILIKE ?", "%STR%").exists?   # no tipping off
    assert_raises(RiskCasesService::Error) { RiskCasesService.close!(RiskCase.create!(user: ops, title: "self"), by: ops, note: "x") }
  end
end
