require "test_helper"

# W12 x W8: the behaviour score for mobile money-out (Mobile::MoneyOutRisk + BehaviourRisk) keeps
# the hot-path cost rule, and Idempotency can hand back a "not yet" answer without storing it.
class W12MobileBehaviourRiskTest < ActiveSupport::TestCase
  setup do
    @sender = user("Mobile Sender")
    @sender.update_columns(created_at: 30.days.ago)
    fund(@sender, 500_000_00)
    @friend = user("Friend")
    @friend.update_columns(created_at: 30.days.ago)
    2.times { Transfer.create!(public_id: Transfer.new_public_id, sender: @sender, recipient: @friend, amount_minor: 1_000_00, mode: "live", status: "completed", created_at: 3.days.ago) }
    @device = MobileDevice.create!(user: @sender, platform: "android", label: "Test (Android)", device_public_key: "k#{SecureRandom.hex(4)}",
                                   presence_public_key: "p#{SecureRandom.hex(4)}", device_key_digest: SecureRandom.hex(32), token_family: SecureRandom.uuid)
    @device.update_columns(created_at: 40.days.ago)
  end

  def ctx(step_up: false) = Mobile::MoneyOutRisk.context(device: @device.reload, step_up_passed: step_up, mode: "live")

  def count_queries
    n = 0
    sub = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, p| n += 1 unless p[:name].in?(%w[SCHEMA TRANSACTION]) || p[:cached] }
    yield
    n
  ensure
    ActiveSupport::Notifications.unsubscribe(sub)
  end

  test "hot path: a mobile payment to a KNOWN person costs ONE query" do
    c = ctx
    sc = nil
    assert_equal 1, count_queries { sc = BehaviourRisk.score(sender: @sender, recipient: @friend, amount_minor: 900_00, context: c) }
    assert_equal :allow, sc.action
  end

  test "hot path: a mobile payment to a KNOWN shop costs ONE query" do
    shop = merchant(fee_bps: 0)
    shop.update_columns(created_at: 90.days.ago)
    pi, = PaymentsService.create!(merchant: shop, mode: "live", amount_minor: 500_00, description: "earlier visit")
    PaymentsService.confirm!(intent: pi, customer: @sender)
    pi.update_columns(created_at: 5.days.ago)
    c = ctx
    sc = nil
    assert_equal 1, count_queries { sc = BehaviourRisk.score_merchant(sender: @sender, merchant: shop, amount_minor: 900_00, context: c) }
    assert_equal [:allow, []], [sc.action, sc.reasons]
  end

  test "the device stands in for the session: a new phone and a medium-risk phone raise the score" do
    stranger = user("Stranger")
    stranger.update_columns(created_at: 60.days.ago)
    assert_equal ["new_payee"], BehaviourRisk.score(sender: @sender, recipient: stranger, amount_minor: 500_00, context: ctx).reasons
    @device.update_columns(created_at: 1.hour.ago)
    sc = BehaviourRisk.score(sender: @sender, recipient: stranger, amount_minor: 500_00, context: ctx)
    assert_equal %w[new_payee new_device new_device_new_payee], sc.reasons
    assert_equal :step_up, sc.action
    assert_equal :allow, BehaviourRisk.score(sender: @sender, recipient: stranger, amount_minor: 500_00, context: ctx(step_up: true)).action
    @device.update_columns(risk_level: "medium", created_at: 40.days.ago)
    assert_includes BehaviourRisk.score(sender: @sender, recipient: stranger, amount_minor: 500_00, context: ctx).reasons, "risky_login"
  end

  test "the app sends no client hints and is not penalised for it (hints are web-only)" do
    stranger = user("Stranger 2")
    stranger.update_columns(created_at: 60.days.ago)
    refute_includes BehaviourRisk.score(sender: @sender, recipient: stranger, amount_minor: 500_00, context: ctx).reasons, "no_client_signals"
  end

  test "Idempotency: a NOT_STORED answer is returned and its work commits, but the key stays free for the retry" do
    runs = 0
    first = Idempotency.run(scope: "t:1", key: "key-not-stored", fingerprint: "f") { runs += 1; [403, { a: 1 }, Idempotency::NOT_STORED] }
    assert_equal [403, false], [first.status, first.replayed]
    assert_nil IdempotencyKey.find_by(scope: "t:1", key: "key-not-stored")
    second = Idempotency.run(scope: "t:1", key: "key-not-stored", fingerprint: "f") { runs += 1; [201, { ok: true }] }
    assert_equal 201, second.status
    third = Idempotency.run(scope: "t:1", key: "key-not-stored", fingerprint: "f") { runs += 1; [500, {}] }
    assert_equal [201, true], [third.status, third.replayed]
    assert_equal 2, runs
  end
end
