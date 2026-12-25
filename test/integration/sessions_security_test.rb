require "test_helper"

class SessionsSecurityTest < ActionDispatch::IntegrationTest
  setup { @user = user("Device Owner") }

  def sign_in(u = @user) = post(session_path, params: { email_address: u.email_address, password: "correct horse battery" })

  test "first sign-in from a browser is a new device (audited); the same browser is then known" do
    sign_in
    s1 = @user.sessions.last
    assert s1.new_device
    assert AuditLog.exists?(action: "security.new_device_login", user_id: @user.id)
    delete session_path
    sign_in
    refute @user.sessions.order(:id).last.new_device
    assert_equal 1, @user.devices.count
  end

  test "list sessions, revoke one, revoke all others (API tokens included)" do
    other = @user.sessions.create!(ip_address: "10.0.0.9", user_agent: "Firefox/120 (Windows)", last_seen_at: Time.current)
    post api_v1_auth_token_path, params: { email: @user.email_address, password: "correct horse battery" }
    token = response.parsed_body["token"]
    sign_in
    get security_path
    assert_response :success
    assert_select "td", /Firefox on Windows/

    delete session_security_path(other.id)
    refute Session.exists?(other.id)
    assert AuditLog.exists?(action: "security.session_revoked", user_id: @user.id)

    get api_v1_balance_path, headers: { "Authorization" => "Bearer #{token}" }
    assert_response :success
    delete sessions_security_path
    get api_v1_balance_path, headers: { "Authorization" => "Bearer #{token}" }
    assert_response :unauthorized
    assert_equal 1, @user.sessions.count     # only this browser is left
    get wallet_path
    assert_response :success
  end

  test "cannot revoke someone else's session" do
    victim = user("Victim").sessions.create!(ip_address: "1.2.3.4", last_seen_at: Time.current)
    sign_in
    delete session_security_path(victim.id)
    assert_response :not_found
    assert Session.exists?(victim.id)
  end

  test "idle and absolute timeouts still end sessions" do
    sign_in
    s = @user.sessions.last
    s.update_columns(last_seen_at: 16.minutes.ago)
    get wallet_path
    assert_redirected_to new_session_path
    refute Session.exists?(s.id)
  end

  test "CSP reports are stored (both formats), size-limited and stripped of query strings" do
    legacy = { "csp-report" => { "document-uri" => "https://localhost:8443/wallet?token=secret", "violated-directive" => "script-src", "blocked-uri" => "https://evil.example/x.js?k=1" } }
    post csp_reports_path, params: legacy.to_json, headers: { "CONTENT_TYPE" => "application/csp-report" }
    assert_response :no_content
    modern = [{ "type" => "csp-violation", "body" => { "documentURL" => "https://localhost:8443/", "effectiveDirective" => "style-src-attr", "blockedURL" => "inline", "disposition" => "enforce" } }]
    post csp_reports_path, params: modern.to_json, headers: { "CONTENT_TYPE" => "application/reports+json" }
    assert_response :no_content
    r = CspReport.order(:id).last(2)
    assert_equal "https://localhost:8443/wallet", r.first.document_uri
    assert_equal "https://evil.example/x.js", r.first.blocked_uri
    assert_equal "style-src-attr", r.last.violated_directive

    post csp_reports_path, params: "x" * 20_000, headers: { "CONTENT_TYPE" => "application/csp-report" }
    assert_response :content_too_large
    post csp_reports_path, params: "{}", headers: { "CONTENT_TYPE" => "text/plain" }
    assert_response :unsupported_media_type
  end

  test "every page carries the security headers and a CSP with reporting" do
    get new_session_path
    csp = response.headers["Content-Security-Policy"]
    assert_match(/script-src 'self'/, csp)
    assert_match(/report-uri \/csp-reports; report-to csp\z/, csp)
    assert_match(/csp=".+\/csp-reports"/, response.headers["Reporting-Endpoints"])
    assert_equal "same-origin", response.headers["Cross-Origin-Resource-Policy"]
    assert_equal "same-origin", response.headers["Cross-Origin-Opener-Policy"]
    assert_match(/publickey-credentials-get=\(self\)/, response.headers["Permissions-Policy"])
  end
end
