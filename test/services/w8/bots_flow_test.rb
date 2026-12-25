require "test_helper"

# W8 bots: money-flow anomaly detection (FlowAnomaly: EWMA/z-score + mule fan-in/fan-out).
class W8BotsFlowTest < ActiveSupport::TestCase
  def tx(from, to, amount, at: Time.current - 10.seconds)
    Transfer.create!(public_id: Transfer.new_public_id, sender: from, recipient: to, amount_minor: amount, mode: "test", status: "completed", created_at: at)
  end

  setup { FlowCursor.delete_all }

  test "EWMA learns a user's normal; a far-out big transfer raises amount_anomaly, normal ones do not" do
    u, f = user("Regular"), user("Friend")
    10.times { |i| tx(u, f, 1_000_00 + i * 50_00, at: (20 - i).minutes.ago) }
    FlowAnomaly.run!
    stat = FlowStat.find_by(subject_type: "user", subject_id: u.id, metric: "amount")
    assert_equal 10, stat.n
    assert_in_delta 1_200_00, stat.mean, 200_00
    refute RiskAlert.exists?(user: u, rule: "amount_anomaly")
    tx(u, f, 1_300_00)
    FlowAnomaly.run!
    refute RiskAlert.exists?(user: u, rule: "amount_anomaly")
    tx(u, f, 40_000_00)
    FlowAnomaly.run!
    assert RiskAlert.exists?(user: u, rule: "amount_anomaly")
  end

  test "each transfer is read once (cursor) and fresh rows are left for the next run" do
    u, f = user("C"), user("D")
    tx(u, f, 100_00)
    tx(u, f, 100_00, at: Time.current)   # newer than SETTLE: not read yet
    FlowAnomaly.run!
    assert_equal 1, FlowStat.find_by(subject_type: "user", subject_id: u.id).n
    FlowAnomaly.run!
    assert_equal 1, FlowStat.find_by(subject_type: "user", subject_id: u.id).n
  end

  test "fan-in mule (many senders, money passed straight on) opens a high-severity case" do
    mule, boss = user("Mule"), user("Boss")
    5.times { |i| tx(user("Victim #{i}"), mule, 4_000_00) }
    tx(mule, boss, 15_000_00)
    FlowAnomaly.detect_mules!
    a = RiskAlert.find_by(user: mule, rule: "mule_fan_in")
    assert a
    assert a.risk_case_id
    FlowAnomaly.detect_mules!
    assert_equal 1, RiskAlert.where(user: mule, rule: "mule_fan_in").count   # deduplicated
  end

  test "a popular payee that keeps the money (a shop, a landlord) is not a fan-in mule" do
    shop = user("Shop")
    6.times { |i| tx(user("Buyer #{i}"), shop, 1_000_00) }
    FlowAnomaly.detect_mules!
    refute RiskAlert.exists?(user: shop, rule: "mule_fan_in")
  end

  test "fan-out to many new payees in an hour is flagged" do
    d = user("Disperser")
    6.times { |i| tx(d, user("Out #{i}"), 2_000_00) }
    FlowAnomaly.detect_mules!
    assert RiskAlert.exists?(user: d, rule: "mule_fan_out")
  end

  test "merchant burst of payment attempts far above its normal raises merchant_volume_anomaly" do
    m = merchant
    base = 3.hours.ago
    8.times { |b| 2.times { PaymentIntent.create!(merchant: m, mode: "test", amount_minor: 500_00, fee_minor: 0, client_secret_digest: SecureRandom.hex, created_at: base + b * 10.minutes) } }
    25.times { PaymentIntent.create!(merchant: m, mode: "test", amount_minor: 100_00, fee_minor: 0, client_secret_digest: SecureRandom.hex, created_at: 30.seconds.ago) }
    FlowAnomaly.run!
    assert RiskAlert.exists?(merchant: m, rule: "merchant_volume_anomaly")
  end
end
