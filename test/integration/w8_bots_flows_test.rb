require "test_helper"

# W8 bots: the defences through real requests (sign-in, sign-up, API token, guest card checkout,
# risky sessions, honeytokens, blocked sources).
class W8BotsFlowsTest < ActionDispatch::IntegrationTest
  setup do
    BotGuard.reset!
    Thread.current[:bot_guard_enforce] = true   # requests run on this thread in integration tests
  end
  teardown { Thread.current[:bot_guard_enforce] = nil; BotGuard.reset! }   # no IP block leaks into later tests

  # What a real browser's pow_controller.js does: read the challenge from the form and solve it.
  def pow_params(html)
    ch = html[/name="pow_challenge" value="([^"]+)"/, 1] or return {}
    ch = CGI.unescapeHTML(ch)
    { pow_challenge: ch, pow_nonce: ProofOfWork.solve(ch, html[/data-pow-bits-value="(\d+)"/, 1].to_i) }
  end

  test "login: no PoW for a first attempt; after 3 failures the form carries one and it is enforced" do
    u = user("Login Owner")
    get new_session_path
    refute_match "pow_challenge", response.body
    3.times { post session_path, params: { email_address: u.email_address, password: "wrong" } }
    post session_path, params: { email_address: u.email_address, password: "correct horse battery" }
    assert_redirected_to new_session_path(email_address: u.email_address)   # refused before the password is even checked
    get new_session_path(email_address: u.email_address)
    assert_match "data-controller=\"pow\"", response.body
    post session_path, params: { email_address: u.email_address, password: "correct horse battery" }.merge(pow_params(response.body))
    assert_redirected_to wallet_url
    assert_operator u.sessions.last.bot_risk, :>=, 40, "a success right after failures from this IP is a risky sign-in"
  end

  test "risky session cannot plant a passkey or a payee" do
    u = user("ATO Victim")
    3.times { post session_path, params: { email_address: "nobody#{_1}@x.pk", password: "x" } }
    get new_session_path(email_address: u.email_address)
    post session_path, params: { email_address: u.email_address, password: "correct horse battery" }.merge(pow_params(response.body))
    post options_passkeys_path, as: :json
    assert_response :forbidden
    post beneficiaries_path, params: { nickname: "x", kind: "iban", iban: "PK36SCBL0000001123456702" }
    assert_redirected_to security_path
    assert AuditLog.exists?(action: "security.risky_session_refused")
  end

  test "sign-up always needs a proof-of-work" do
    get new_registration_path
    assert_match "pow_challenge", response.body
    form = { user: { full_name: "New Person", email_address: "new#{SecureRandom.hex(3)}@x.pk", password: "correct horse battery" } }
    post registration_path, params: form
    assert_response :unprocessable_entity
    post registration_path, params: form.merge(pow_params(response.body))
    assert_redirected_to wallet_path
  end

  test "API token: failures now count toward lockout and a PoW is demanded after 3 (428 with a challenge)" do
    u = user("Api Owner")
    3.times { post api_v1_auth_token_path, params: { email: u.email_address, password: "wrong" } }
    assert_equal 3, u.reload.failed_logins
    post api_v1_auth_token_path, params: { email: u.email_address, password: "correct horse battery" }
    assert_response 428
    pow = response.parsed_body.dig("error", "pow")
    post api_v1_auth_token_path, params: { email: u.email_address, password: "correct horse battery" },
         headers: { "QasidPay-PoW-Challenge" => pow["challenge"], "QasidPay-PoW-Nonce" => ProofOfWork.solve(pow["challenge"], pow["bits"]) }
    assert_response :created
  end

  test "decoy login and decoy API key: alarm + the source is blocked at the edge of the app" do
    Honeytoken.plant_defaults!
    post session_path, params: { email_address: Honeytoken::DECOY_LOGINS.keys.first, password: "admin123" }
    assert RiskAlert.where(rule: "honeytoken").exists?
    get new_session_path
    assert_response :forbidden   # Rack::Attack blocklist "bots/blocked"
    BotGuard.reset!
    get api_v1_balance_path, headers: { "Authorization" => "Bearer #{Honeytoken.docs_api_key}" }
    assert_response :unauthorized
    get api_v1_balance_path
    assert_response :forbidden
  end

  test "docs page shows the decoy key (bait) in its signed-request example" do
    get docs_path
    assert_match Honeytoken.docs_api_key, response.body
  end

  test "guest card checkout: generic declines, the intent dies after 3, the source after 5; each wrong CVV on a real card is a decline on that card" do
    m = merchant
    owner = user("Card Owner")
    fund(owner, 50_000_00)
    card = Card.issue!(owner, "live")
    intents = 3.times.map { PaymentsService.create!(merchant: m, mode: "live", amount_minor: 150_00) }
    pay = lambda do |(pi, secret), number: card.pan, cvc: "000", exp: [card.exp_month, card.exp_year]|
      get checkout_path(pi.public_id, secret:)
      post checkout_card_path(pi.public_id, secret:), params: { number:, cvc:, exp_month: exp[0], exp_year: exp[1] }.merge(pow_params(response.body))
      flash[:alert] || flash[:notice]
    end
    wrong = (0..999).map { format("%03d", _1) }.reject { [card.dynamic_cvv, card.dynamic_cvv(1.hour.ago)].include?(_1) }
    assert_equal "Your card was declined.", pay.(intents[0], cvc: wrong[0])
    assert_equal "Your card was declined.", pay.(intents[0], number: "4242420000000000")   # unknown number: same answer
    assert_equal "Your card was declined.", pay.(intents[0], cvc: wrong[1])
    assert_match "cancelled", pay.(intents[0], cvc: card.dynamic_cvv)                    # burned intent: even the right CVV is refused
    assert_equal "canceled", intents[0][0].reload.status
    pay.(intents[1], cvc: wrong[2])
    pay.(intents[1], cvc: wrong[3])
    assert_match "Too many declined cards", pay.(intents[2], cvc: card.dynamic_cvv)        # 5 declines from this IP
    assert_equal 4, card.authorizations.where(status: "declined").count
  end

  test "guest card checkout: the right details pay" do
    m = merchant
    owner = user("Payer")
    fund(owner, 5_000_00)
    card = Card.issue!(owner, "live")
    pi, secret = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 150_00)
    get checkout_path(pi.public_id, secret:)
    post checkout_card_path(pi.public_id, secret:), params: { number: card.pan, cvc: card.dynamic_cvv, exp_month: card.exp_month, exp_year: card.exp_year }.merge(pow_params(response.body))
    assert_equal "succeeded", pi.reload.status
  end
end
