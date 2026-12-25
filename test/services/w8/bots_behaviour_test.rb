require "test_helper"

# W8 bots: behavioural risk scoring on transfers (BehaviourRisk via RiskEngine/TransfersService).
class W8BotsBehaviourTest < ActiveSupport::TestCase
  teardown { BotGuard.reset! }   # no counters / IP blocks leak into later tests
  setup do
    BotGuard.reset!
    @sender = user("Sender")
    @sender.update_columns(created_at: 30.days.ago)
    fund(@sender, 500_000_00)
    @friend = user("Friend")
    @friend.update_columns(created_at: 30.days.ago)
    2.times { Transfer.create!(public_id: Transfer.new_public_id, sender: @sender, recipient: @friend, amount_minor: 1_000_00, mode: "live", status: "completed", created_at: 3.days.ago) }
  end

  def session_for(u, bot_risk: 0) = u.sessions.create!(ip_address: "1.2.3.4", user_agent: "Firefox", last_seen_at: Time.current, bot_risk:)
  def ctx(session, channel: "api", hint: nil, step_up: false) = BehaviourRisk.context(channel:, session:, hint:, step_up_passed: step_up)

  def send!(to, amount, context)
    BotGuard.with_enforcement { TransfersService.send_money!(sender: @sender, recipient_handle: to.email_address, amount_minor: amount, context:) }
  end

  test "a normal payment to a known payee is allowed (no false positive)" do
    t = send!(@friend, 1_200_00, ctx(session_for(@sender)))
    assert_equal "completed", t.status
  end

  test "a single new payee with a small amount is allowed" do
    stranger = user("Stranger")
    stranger.update_columns(created_at: 60.days.ago)
    assert send!(stranger, 500_00, ctx(session_for(@sender)))
  end

  test "rapid new-payee fan-out: the third new payee in an hour needs a step-up, a step-up lets it through" do
    s = session_for(@sender)
    payees = 3.times.map { user("Mule #{_1}") }
    send!(payees[0], 2_000_00, ctx(s))
    send!(payees[1], 2_000_00, ctx(s))
    err = assert_raises(TransfersService::Rejected) { send!(payees[2], 2_000_00, ctx(s)) }
    assert_equal "step_up_required", err.code
    assert send!(payees[2], 2_000_00, ctx(s, step_up: true))
  end

  test "risky session (sign-in looked like credential stuffing) + new payee + high amount is blocked and opens a case" do
    s = session_for(@sender, bot_risk: 60)
    mule = user("Fresh Mule")
    err = assert_raises(TransfersService::Rejected) { send!(mule, 20_000_00, ctx(s)) }
    assert_equal "risk_behaviour", err.code
    alert = RiskAlert.where(user: @sender, rule: "behaviour").last
    assert_includes alert.details["reasons"], "risky_login"
    assert alert.risk_case_id, "a high-severity alert joins a risk case"
  end

  test "collector wallet: paying a payee that 3+ others paid in the last hour is suspicious" do
    hub = user("Hub")
    3.times { |i| Transfer.create!(public_id: Transfer.new_public_id, sender: user("P#{i}"), recipient: hub, amount_minor: 3_000_00, mode: "live", status: "completed") }
    sc = BehaviourRisk.score(sender: @sender, recipient: hub, amount_minor: 3_000_00, context: ctx(session_for(@sender)))
    assert_includes sc.reasons, "payee_fan_in"
    assert_equal :step_up, sc.action
  end

  test "client hints can never create a suspicion alone; they add to a server one" do
    automated = { t: 200, k: 10, ks: 0, wd: 1 }.to_json
    sc = BehaviourRisk.score(sender: @sender, recipient: @friend, amount_minor: 1_000_00, context: ctx(session_for(@sender), channel: "web", hint: automated))
    assert_equal 0, sc.points
    stranger = user("Stranger2")
    sc2 = BehaviourRisk.score(sender: @sender, recipient: stranger, amount_minor: 1_000_00, context: ctx(session_for(@sender), channel: "web", hint: automated))
    assert_includes sc2.reasons, "automation_flag"
    assert sc2.reasons.count { %w[automation_flag instant_fill robotic_typing no_client_signals].include?(_1) } <= 2
    assert sc2.points <= 15 + 10 + BehaviourRisk::HINT_MAX
  end

  test "malformed or oversized hints are ignored" do
    assert_nil BehaviourRisk.parse_hint("{" * 10)
    assert_nil BehaviourRisk.parse_hint("x" * 500)
    assert_equal({ "t" => 5 }, BehaviourRisk.parse_hint({ t: 5, evil: "<script>" }.to_json))
  end

  test "amount far above this user's EWMA is flagged" do
    FlowStat.create!(subject_type: "user", subject_id: @sender.id, metric: "amount", mean: 1_000_00, var: (200_00.0**2), n: 20)
    sc = BehaviourRisk.score(sender: @sender, recipient: @friend, amount_minor: 9_000_00, context: ctx(session_for(@sender)))
    assert_includes sc.reasons, "amount_unusual"
  end

  test "without a context (old callers) or with enforcement off nothing changes" do
    mule = user("Mule X")
    assert TransfersService.send_money!(sender: @sender, recipient_handle: mule.email_address, amount_minor: 1_000_00)
    assert TransfersService.send_money!(sender: @sender, recipient_handle: mule.email_address, amount_minor: 1_000_00, context: ctx(session_for(@sender, bot_risk: 90)))
  end

  def new_device_session(u)
    d, _ = Device.register!(u, user_agent: "Chrome on Windows", ip: "198.51.100.7")
    u.sessions.create!(ip_address: "198.51.100.7", user_agent: "Chrome", last_seen_at: Time.current, device: d, new_device: true)
  end

  test "clean account takeover (fresh browser, no failed logins): small chunks to a new payee still need a step-up" do
    s = new_device_session(@sender)
    mule = user("Quiet Mule")
    err = assert_raises(TransfersService::Rejected) { send!(mule, 5_000_00, ctx(s)) }
    assert_equal "step_up_required", err.code
  end

  test "a new browser paying a KNOWN payee the usual amount is fine (no friction for the owner)" do
    assert send!(@friend, 1_500_00, ctx(new_device_session(@sender)))
  end

  test "draining most of the balance within an hour is a signal even to known payees" do
    poor = user("Small Wallet")
    poor.update_columns(created_at: 30.days.ago)
    fund(poor, 10_000_00)
    Transfer.create!(public_id: Transfer.new_public_id, sender: poor, recipient: @friend, amount_minor: 100_00, mode: "live", status: "completed", created_at: 5.days.ago)
    sc = BehaviourRisk.score(sender: poor, recipient: @friend, amount_minor: 8_000_00, context: ctx(session_for(poor)))
    assert_includes sc.reasons, "balance_drain"
  end

  test "step-ups the payer never passes raise ONE SOC alert per user per hour (ATO / agent probing)" do
    s = new_device_session(@sender)
    mules = 4.times.map { user("Probe Mule #{_1}") }
    mules.each { |m| assert_raises(TransfersService::Rejected) { send!(m, 5_000_00, ctx(s)) } }
    alerts = RiskAlert.where(user: @sender, rule: "behaviour_step_up_repeated")
    assert_equal 1, alerts.count
    assert_equal "review", alerts.first.decision
  end

  test "hot path: a small payment to a known payee costs ONE query (it runs under the wallet lock)" do
    sess = session_for(@sender)
    c = ctx(sess)
    n = 0
    sub = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, p| n += 1 unless p[:name].in?(%w[SCHEMA TRANSACTION]) || p[:cached] }
    sc = BehaviourRisk.score(sender: @sender, recipient: @friend, amount_minor: 900_00, context: c)
    ActiveSupport::Notifications.unsubscribe(sub)
    assert_equal :allow, sc.action
    assert_equal 1, n, "known payee + small amount: no new-payee query, no FlowStat / wallet read"
  end
end
