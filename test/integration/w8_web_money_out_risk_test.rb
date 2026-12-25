require "test_helper"

# W8 x W12: every WEB money-out form now gets the BehaviourRisk score the web transfer form had
# (block >= 75, step-up >= 40): paying a payment request (and a split-bill share), quick pay to a
# person (/to/:handle), the static shop QR (/m/:id), Raast, withdrawals, cross-currency sends to a
# person and setting up a standing order. A step-up maps to the web step-up flow (passkey / TOTP,
# the form comes back with step_up=1); a block is the standard alert + RiskAlert + case.
class W8WebMoneyOutRiskTest < ActionDispatch::IntegrationTest
  setup do
    BotGuard.reset!
    Thread.current[:bot_guard_enforce] = true   # requests run on this thread in integration tests
    @payer = aged("Payer")
    fund(@payer, 500_000_00)
  end
  teardown { Thread.current[:bot_guard_enforce] = nil; BotGuard.reset! }

  def aged(name, days: 60) = user(name).tap { _1.update_columns(created_at: days.days.ago) }
  def paid!(from, to, amount = 1_000_00, at: 3.days.ago) = Transfer.create!(public_id: Transfer.new_public_id, sender: from, recipient: to, amount_minor: amount, mode: "live", status: "completed", created_at: at)

  # A web sign-in. `known_browser`: the browser is old (no new_device signal), as for the owner on their own laptop.
  def sign_in(u, known_browser: false)
    post session_path, params: { email_address: u.email_address, password: "correct horse battery" }
    return unless known_browser
    Device.where(user: u).update_all(created_at: 30.days.ago)
    u.sessions.update_all(new_device: false)   # a recognised browser (device cookie) signs in with new_device: false
  end

  # 2FA turned on; the signed-in session counts as having passed it (a real 2FA sign-in would use up
  # the current 30 s TOTP step, which the step-up below needs).
  def with_totp(u)
    u.update!(totp_secret: ROTP::Base32.random, totp_enabled: true)
    u.sessions.update_all(second_factor_passed: true)
    u
  end
  def totp_now(u) = u.reload.totp.now
  def key = SecureRandom.uuid
  def flash_alert = flash[:alert].to_s

  # ---- paying a payment request ----

  test "web request pay: a KNOWN payee is not challenged, and the score costs ONE query" do
    asker = aged("Known Asker")
    2.times { paid!(@payer, asker) }
    req = RequestsService.create!(requester: asker, amount_minor: 900_00, mode: "live", payer_handle: @payer.handle)
    sign_in(@payer, known_browser: true)
    queries = nil
    orig = BehaviourRisk.method(:score)
    stub_singleton(BehaviourRisk, :score, lambda { |**kw|
      n = 0
      sub = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, p| n += 1 unless p[:name].in?(%w[SCHEMA TRANSACTION]) || p[:cached] }
      orig.call(**kw).tap { ActiveSupport::Notifications.unsubscribe(sub); queries = n }
    }) do
      post pay_payment_request_path(req.token), params: { idempotency_key: key }
    end
    t = Transfer.find_by!(sender: @payer, recipient: asker, amount_minor: 900_00)
    assert_redirected_to transfer_path(t.public_id)
    assert_equal "paid", req.reload.status
    assert_equal 1, queries, "known payee + small amount: the score is one SQL round trip (it runs under the wallet lock)"
  end

  test "web request pay: a NEW payee from a new browser is stepped up; the 2FA code approves it" do
    asker = user("New Asker")
    req = RequestsService.create!(requester: asker, amount_minor: 4_000_00, mode: "live", payer_handle: @payer.handle)
    sign_in(@payer)   # fresh browser: new_device + new_device_new_payee + new_payee = 40+
    with_totp(@payer)
    post pay_payment_request_path(req.token), params: { idempotency_key: key }
    assert_redirected_to payment_request_path(req.token, step_up: 1)
    assert_match "Confirm this payment", flash_alert
    assert_equal "open", req.reload.status
    get payment_request_path(req.token, step_up: 1)
    assert_select "input[name=step_up][value='1']"
    assert_select "input[name=totp_code]"
    assert_select "form[data-webauthn-threshold-value='0']"
    post pay_payment_request_path(req.token), params: { idempotency_key: key, step_up: "1", totp_code: totp_now(@payer) }
    assert_equal "paid", req.reload.status
    assert_redirected_to transfer_path(req.transfer.public_id)
  end

  test "web request pay: a score of 75 or more is blocked with the standard alert, an alert and a case" do
    hub = aged("Collector")
    2.times { |i| paid!(@payer, aged("New #{i}"), at: 20.minutes.ago) }   # new-payee burst
    3.times { |i| paid!(aged("Payer #{i}"), hub, 3_000_00, at: 10.minutes.ago) }   # fan-in to the hub
    req = RequestsService.create!(requester: hub, amount_minor: 3_000_00, mode: "live", payer_handle: @payer.handle)
    sign_in(@payer)
    post pay_payment_request_path(req.token), params: { idempotency_key: key }
    assert_redirected_to payment_request_path(req.token)
    assert_match "Blocked by risk check", flash_alert
    assert_equal "open", req.reload.status
    assert_nil Transfer.find_by(sender: @payer, recipient: hub, amount_minor: 3_000_00)
    alert = RiskAlert.where(user: @payer, rule: "behaviour").last
    assert_equal "blocked", alert.decision
    assert_operator alert.details["score"], :>=, BehaviourRisk::BLOCK_AT
    assert alert.risk_case_id, "a block opens / joins a risk case"
  end

  test "web request pay: the RiskAlert commits even though the payment is refused (returned out of the savepoint)" do
    hub = aged("Collector 2")
    2.times { |i| paid!(@payer, aged("Burst #{i}"), at: 20.minutes.ago) }
    3.times { |i| paid!(aged("Feeder #{i}"), hub, 3_000_00, at: 10.minutes.ago) }
    req = RequestsService.create!(requester: hub, amount_minor: 3_000_00, mode: "live", payer_handle: @payer.handle)
    sign_in(@payer)
    before = RiskAlert.where(user: @payer).count
    k = key
    post pay_payment_request_path(req.token), params: { idempotency_key: k }
    assert_equal before + 1, RiskAlert.where(user: @payer).count, "exactly one alert written by the refused payment"
    assert RiskAlert.where(user: @payer, rule: "behaviour", decision: "blocked").exists?, "the alert row survived the refused payment"
    stored = IdempotencyKey.find_by(key: k)
    assert_equal 422, stored.response_status, "the block is the stored answer for this key (run_once)"
    post pay_payment_request_path(req.token), params: { idempotency_key: k }
    assert_equal 1, RiskAlert.where(user: @payer, rule: "behaviour", decision: "blocked").count, "a resubmit replays the answer, it does not score again"
  end

  test "web request pay above the threshold still needs the passkey / 2FA step-up" do
    asker = aged("Big Asker")
    2.times { paid!(@payer, asker) }
    req = RequestsService.create!(requester: asker, amount_minor: 20_000_00, mode: "live", payer_handle: @payer.handle)
    sign_in(@payer, known_browser: true)
    with_totp(@payer)
    post pay_payment_request_path(req.token), params: { idempotency_key: key }
    assert_redirected_to payment_request_path(req.token)
    assert_equal "open", req.reload.status
    post pay_payment_request_path(req.token), params: { idempotency_key: key, totp_code: totp_now(@payer) }
    assert_equal "paid", req.reload.status
  end

  test "split-bill share: paid through the same scored request flow" do
    creator = user("Dinner Host")
    split = SplitBillsService.create!(creator:, mode: "live", total_minor: 8_000_00, handles: [@payer.handle], note: "Dinner", include_me: true)
    req = PaymentRequest.where(payer: @payer).last
    assert req, "the share is a payment request to the payer (#{split.public_id})"
    sign_in(@payer)
    post pay_payment_request_path(req.token), params: { idempotency_key: key }
    assert_redirected_to payment_request_path(req.token, step_up: 1)
    assert_equal "open", req.reload.status
  end

  # ---- the other web money-out forms ----

  test "quick pay (/to/:handle): a new payee from a new browser is stepped up, the 2FA code approves it" do
    stranger = user("QR Stranger")
    sign_in(@payer)
    with_totp(@payer)
    post quick_pay_path(stranger.handle), params: { idempotency_key: key, amount: "4,000" }
    assert_redirected_to quick_pay_path(stranger.handle, amount: "4,000", step_up: 1)
    assert_nil Transfer.find_by(sender: @payer, recipient: stranger)
    post quick_pay_path(stranger.handle), params: { idempotency_key: key, amount: "4,000", step_up: "1", totp_code: totp_now(@payer) }
    assert Transfer.find_by(sender: @payer, recipient: stranger, amount_minor: 4_000_00)
  end

  test "quick pay: a known payee on the owner's own browser is not challenged" do
    friend = aged("QR Friend")
    2.times { paid!(@payer, friend) }
    sign_in(@payer, known_browser: true)
    post quick_pay_path(friend.handle), params: { idempotency_key: key, amount: "1,200" }
    assert Transfer.find_by(sender: @payer, recipient: friend, amount_minor: 1_200_00)
  end

  test "static shop QR (/m/:id): a new shop from a new browser is stepped up; the 2FA code pays it" do
    shop = merchant
    sign_in(@payer)
    with_totp(@payer)
    post merchant_qr_path(shop.public_id), params: { idempotency_key: key, amount: "3,000" }
    assert_redirected_to merchant_qr_path(shop.public_id, amount: "3,000", step_up: 1)
    refute PaymentIntent.where(customer_id: @payer.id, merchant: shop).where(status: BehaviourRisk::PAID_STATUSES).exists?
    post merchant_qr_path(shop.public_id), params: { idempotency_key: key, amount: "3,000", step_up: "1", totp_code: totp_now(@payer) }
    assert PaymentIntent.where(customer_id: @payer.id, merchant: shop, amount_minor: 3_000_00).where(status: BehaviourRisk::PAID_STATUSES).exists?
  end

  test "static shop QR above the threshold needs the step-up (it had none before)" do
    shop = merchant
    sign_in(@payer, known_browser: true)
    post merchant_qr_path(shop.public_id), params: { idempotency_key: key, amount: "15,000" }
    assert_match "passkey or a 2FA code", flash_alert
    refute PaymentIntent.where(customer_id: @payer.id, merchant: shop).where(status: BehaviourRisk::PAID_STATUSES).exists?
  end

  def beneficiary!(u, created: Time.current)
    u.beneficiaries.create!(nickname: "Cousin", kind: "iban", iban: "PK36SCBL0000001123456702", iban_masked: "PK36 •••• 6702",
                            account_title: "A Cousin", bank_name: "Sandbox Bank", verified_at: created, created_at: created)
  end

  test "Raast: a payee saved today, paid at once from a new browser, is stepped up and nothing is reserved" do
    b = beneficiary!(@payer)
    sign_in(@payer)
    with_totp(@payer)
    post pay_beneficiary_path(b.public_id), params: { idempotency_key: key, amount: "5,000" }
    assert_redirected_to beneficiaries_path(step_up: b.public_id, amount: "5,000")
    assert_match "Confirm this payment", flash_alert
    refute BankTransfer.where(user: @payer, beneficiary: b).exists?
    post pay_beneficiary_path(b.public_id), params: { idempotency_key: key, amount: "5,000", step_up: "1", totp_code: totp_now(@payer) }
    assert BankTransfer.where(user: @payer, beneficiary: b, amount_minor: 5_000_00).exists?
  end

  test "Raast to a known payee (paid before) on the owner's browser is not challenged; one query" do
    b = beneficiary!(@payer, created: 40.days.ago)
    BankTransfer.create!(direction: "outbound", mode: "live", status: "completed", amount_minor: 2_000_00, user: @payer, beneficiary: b, kind: "raast", iban_masked: b.iban_masked, created_at: 10.days.ago)
    n = 0
    sub = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, p| n += 1 unless p[:name].in?(%w[SCHEMA TRANSACTION]) || p[:cached] }
    sc = BehaviourRisk.score_bank(sender: @payer, amount_minor: 900_00, beneficiary: b, context: BehaviourRisk.context(channel: "web", session: nil, step_up_passed: false))
    ActiveSupport::Notifications.unsubscribe(sub)
    assert_equal [:allow, 1], [sc.action, n]
    sign_in(@payer, known_browser: true)
    post pay_beneficiary_path(b.public_id), params: { idempotency_key: key, amount: "2,000" }
    assert BankTransfer.where(user: @payer, beneficiary: b, amount_minor: 2_000_00, status: %w[pending awaiting_approval]).exists?
  end

  test "withdrawal without a second factor: a new browser draining the wallet to a new IBAN is blocked, with an alert" do
    poor = aged("Small Wallet")
    fund(poor, 40_000_00)
    sign_in(poor)
    post withdrawals_path, params: { idempotency_key: key, amount: "25,000", iban: "PK36SCBL0000001123456702" }
    assert_redirected_to new_withdrawal_path
    assert_match "Blocked by risk check", flash_alert
    refute BankTransfer.where(user: poor, direction: "outbound").exists?
    assert RiskAlert.where(user: poor, rule: "behaviour", decision: "blocked").exists?
  end

  test "standing order to a new person from a new browser is stepped up when it is SET UP (the job never scores)" do
    stranger = user("Rent Taker")
    sign_in(@payer)
    with_totp(@payer)
    params = { amount: "4,000", frequency: "monthly", start_on: Date.current.to_s, recipient: stranger.handle }
    post scheduled_transfers_path, params: params
    assert_redirected_to scheduled_transfers_path(step_up: 1)
    refute @payer.scheduled_transfers.exists?
    post scheduled_transfers_path, params: params.merge(step_up: "1", totp_code: totp_now(@payer))
    assert @payer.scheduled_transfers.where(recipient: stranger).exists?
  end

  test "standing order above the threshold needs the step-up (it had none before)" do
    friend = aged("Landlord")
    2.times { paid!(@payer, friend) }
    sign_in(@payer, known_browser: true)
    post scheduled_transfers_path, params: { amount: "50,000", frequency: "once", start_on: Date.current.to_s, recipient: friend.handle }
    assert_match "passkey or a 2FA code", flash_alert
    refute @payer.scheduled_transfers.exists?
  end

  test "cross-currency send to a new person from a new browser is stepped up; converting your own money is not scored" do
    stranger = user("FX Stranger")
    sign_in(@payer)
    with_totp(@payer)
    q = FxService.quote!(user: @payer, mode: "live", sell_currency: "PKR", buy_currency: "PKR", sell_minor: 4_000_00, recipient: stranger)
    post execute_currencies_path, params: { quote: q.public_id, idempotency_key: key }
    assert_redirected_to currencies_path(quote: q.public_id)
    assert_match "Confirm this payment", flash_alert
    assert_equal "open", q.reload.status
    post execute_currencies_path, params: { quote: q.public_id, idempotency_key: key, totp_code: totp_now(@payer) }
    assert_equal "used", q.reload.status
    own = FxService.quote!(user: @payer, mode: "live", sell_currency: "PKR", buy_currency: "USD", sell_minor: 4_000_00)
    post execute_currencies_path, params: { quote: own.public_id, idempotency_key: key }
    assert_equal "used", own.reload.status
  end
end
