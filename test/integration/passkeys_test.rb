require "test_helper"
require "webauthn/fake_client"

# Passkeys end to end through the real controllers, with the webauthn gem's
# software authenticator standing in for Touch ID / a security key.
class PasskeysTest < ActionDispatch::IntegrationTest
  ORIGIN = ENV.fetch("APP_ORIGIN", "https://localhost:8443")

  setup do
    @user = user("Passkey Person")
    @client = WebAuthn::FakeClient.new(ORIGIN)
  end

  def sign_in(u = @user, password: "correct horse battery")
    post session_path, params: { email_address: u.email_address, password: }
  end

  def register_passkey(nickname: "Test key")
    post options_passkeys_path, as: :json
    assert_response :success
    opts = response.parsed_body
    assert_equal "required", opts.dig("authenticatorSelection", "userVerification")
    cred = @client.create(challenge: opts["challenge"], user_verified: true, backup_eligibility: true)
    post passkeys_path, params: { credential: cred, nickname: }, as: :json
    assert_response :success, response.body
  end

  def assertion_for(path, user_handle: nil, user_verified: true)
    post path, as: :json
    opts = response.parsed_body
    @client.get(challenge: opts["challenge"], user_verified:, user_handle: user_handle && Base64.urlsafe_decode64(user_handle + "=" * (-user_handle.length % 4)))
  end

  test "register a passkey, then sign in with it (counts as two-factor)" do
    sign_in
    register_passkey
    rec = @user.webauthn_credentials.sole
    assert_equal "Test key", rec.nickname
    assert rec.backup_eligible
    assert AuditLog.exists?(action: "security.passkey_added", user_id: @user.id)

    delete session_path
    cred = assertion_for(options_passkey_session_path, user_handle: @user.reload.webauthn_id)
    post passkey_session_path, params: { credential: cred }, as: :json
    assert_response :success, response.body
    s = @user.sessions.order(:id).last
    assert s.second_factor_passed
    assert_equal "passkey", s.auth_method
    get wallet_path
    assert_response :success
  end

  test "a passkey assertion for another site's challenge or without user verification is refused" do
    sign_in
    register_passkey
    delete session_path
    post options_passkey_session_path, as: :json
    forged = @client.get(challenge: Base64.urlsafe_encode64(SecureRandom.random_bytes(32), padding: false), user_verified: true)
    post passkey_session_path, params: { credential: forged }, as: :json
    assert_response :unauthorized

    cred = assertion_for(options_passkey_session_path, user_verified: false)
    post passkey_session_path, params: { credential: cred }, as: :json
    assert_response :unauthorized
    assert AuditLog.where(action: "login.passkey_failed").count >= 2
  end

  test "phishing: an assertion made on a look-alike origin does not verify" do
    sign_in
    register_passkey
    delete session_path
    post options_passkey_session_path, as: :json
    phish = WebAuthn::FakeClient.new("https://qasidpay-login.example", authenticator: @client.send(:authenticator))
    cred = phish.get(challenge: response.parsed_body["challenge"], user_verified: true, rp_id: URI(ORIGIN).host)
    post passkey_session_path, params: { credential: cred }, as: :json
    assert_response :unauthorized
  end

  test "a big transfer needs step-up; the passkey grant is single-use and bound to amount + payee" do
    bob = user("Bob")
    fund(@user, 50_000_00)
    sign_in
    register_passkey
    send_money = ->(amount, to = bob.email_address) {
      post transfers_path, params: { recipient: to, amount:, idempotency_key: SecureRandom.uuid }
    }

    send_money.(20_000)          # Rs 20,000 > threshold, no approval yet
    assert_redirected_to new_transfer_path
    assert_equal 0, Transfer.where(sender_id: @user.id).count

    cred = assertion_for(options_step_up_path)
    post step_up_path, params: { credential: cred, purpose: "transfer", amount: "20000", target: bob.email_address }, as: :json
    assert_response :success, response.body

    send_money.(20_001)          # different amount: grant does not match
    assert_equal 0, Transfer.where(sender_id: @user.id).count
    send_money.(20_000)          # the approved one
    assert_equal 1, Transfer.where(sender_id: @user.id, amount_minor: 20_000_00).count
    send_money.(20_000)          # grant already consumed
    assert_equal 1, Transfer.where(sender_id: @user.id).count
  end

  test "registration needs a fresh or two-factor session" do
    sign_in
    Current.reset
    @user.sessions.last.update_columns(created_at: 2.hours.ago, last_seen_at: Time.current)
    post options_passkeys_path, as: :json
    assert_response :forbidden
  end

  test "a stale password-only session cannot remove the owner's passkey" do
    sign_in
    register_passkey
    cred = @user.webauthn_credentials.last
    @user.sessions.update_all(created_at: 2.hours.ago, last_seen_at: Time.current, second_factor_passed: false)
    delete passkey_path(cred)
    assert_redirected_to security_path
    assert WebauthnCredential.exists?(cred.id)
  end
end
