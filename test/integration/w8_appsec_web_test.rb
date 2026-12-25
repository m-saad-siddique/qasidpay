require "test_helper"
require "csv"

# W8 appsec regressions (bin/redteam appsec, docs/upgrade/W8-parts/appsec.md).
class W8AppsecWebTest < ActionDispatch::IntegrationTest
  # ---------------------------------------------------------------- rl-02: spoofed client IPs
  # Rack (Rack::Attack) and Rails (remote_ip) trusted X-Forwarded-For from ANY private address:
  # from inside the Docker network every request could claim a new IP and dodge the per-IP limits.
  def client_ips(remote, xff)
    seen = nil
    app = ->(env) { seen = [env["action_dispatch.remote_ip"].to_s, Rack::Request.new(env).ip]; [200, {}, []] }
    W8::StripUntrustedForwarded.new(ActionDispatch::RemoteIp.new(app, false, Rails.application.config.action_dispatch.trusted_proxies))
      .call(Rack::MockRequest.env_for("/session", "REMOTE_ADDR" => remote, "HTTP_X_FORWARDED_FOR" => xff))
    seen
  end

  test "rl-02: X-Forwarded-For from a non-proxy peer on the private network is ignored" do
    assert_includes Rails.application.middleware.middlewares.first(3).map(&:klass), W8::StripUntrustedForwarded
    assert_equal ["172.20.0.9", "172.20.0.9"], client_ips("172.20.0.9", "203.0.113.7")
    assert_equal ["10.1.2.3", "10.1.2.3"], client_ips("10.1.2.3", "198.51.100.1, 10.9.9.9")
  end

  test "rl-02: the configured reverse proxy (and loopback) may still tell us the client IP" do
    W8::TRUSTED_PROXIES.instance_variable_set(:@ips, ["172.30.0.2"])
    W8::TRUSTED_PROXIES.instance_variable_set(:@at, Process.clock_gettime(Process::CLOCK_MONOTONIC))
    assert_equal ["203.0.113.7", "203.0.113.7"], client_ips("172.30.0.2", "203.0.113.7")
    assert_equal ["203.0.113.8", "203.0.113.8"], client_ips("127.0.0.1", "203.0.113.8")
    # a client-supplied chain in front of the proxy's own entry: the right-most untrusted hop wins
    assert_equal ["198.51.100.4", "198.51.100.4"], client_ips("172.30.0.2", "6.6.6.6, 198.51.100.4")
  ensure
    W8::TRUSTED_PROXIES.instance_variable_set(:@at, nil)
    W8::TRUSTED_PROXIES.instance_variable_set(:@ips, [])
  end

  # ---------------------------------------------------------------- sf-01: SSRF host forms
  test "sf-01: internal host spellings are refused even when the app cannot resolve them (egress proxy path)" do
    ENV["EGRESS_PROXY"] = "http://egress:8888"
    SafeHttp.resolver = ->(_) { [] }   # the app's view: no public DNS
    %w[https://localhost./x https://localhost../x https://vault.localhost/x https://intranet.local/x https://metadata.google.internal/x
       https://%31%32%37.0.0.1/x https://db/x https://xn--/x https://localtest.me/x https://127.0.0.1.nip.io/x https://app.10-0-0-5.sslip.io/x
       https://192.168.1.1.example.com/x].each do |u|
      assert_raises(SafeHttp::Blocked, u) { SafeHttp.vet!(u, mode: "live") }
    end
    assert_nil SafeHttp.vet!("https://hooks.shop.example/x", mode: "live").ip   # public names still go to the proxy
  ensure
    ENV.delete("EGRESS_PROXY")
    SafeHttp.resolver = nil
  end

  test "sf-01: a webhook endpoint for localhost. is not stored" do
    m = merchant
    ep = m.webhook_endpoints.create(mode: "test", url: "http://localhost./hook")
    refute ep.persisted?
    assert_match(/internal|private/, ep.errors.full_messages.to_sentence)
  end

  # ---------------------------------------------------------------- sq-02: array credentials
  test "sq-02: email_address[]=<victim> neither signs in nor dodges the account lockout" do
    victim = user("Array Victim")
    post session_path, params: { email_address: [victim.email_address], password: "correct horse battery" }
    assert_redirected_to new_session_path
    assert_nil cookies[:session_id].presence
    post session_path, params: { email_address: victim.email_address, password: ["correct horse battery"] }
    assert_redirected_to new_session_path
    victim.update_columns(locked_until: 1.hour.from_now)
    post session_path, params: { email_address: [victim.email_address], password: "correct horse battery" }
    assert_redirected_to new_session_path
    assert_equal 0, victim.sessions.count
  end

  # ---------------------------------------------------------------- st-01: CSV formula injection
  test "st-01: statement CSV defuses formulas hidden behind spaces/quotes and in names" do
    me = user("Csv Victim")
    evil = User.create!(full_name: "=HYPERLINK(\"http://evil.test\",\"x\") Evil", email_address: "#{SecureRandom.hex(4)}@test.pk", password: "correct horse battery", kyc_tier: 2)
    fund(evil, 1_000_00)
    TransfersService.send_money!(sender: evil, recipient_handle: me.email_address, amount_minor: 10_00, note: "hi", mode: "live")
    TransfersService.send_money!(sender: evil, recipient_handle: me.email_address, amount_minor: 10_00, note: nil, mode: "live")
    post session_path, params: { email_address: me.email_address, password: "correct horse battery" }
    get statement_path(format: "csv")
    assert_response :success
    cells = CSV.parse(response.body).flatten.compact
    hits = cells.select { _1.include?("evil.test") }
    assert_operator hits.size, :>=, 2
    hits.each { assert _1.start_with?("'"), "formula cell not defused: #{_1}" }
    ctl = StatementsController.new
    [" =1+1", "\"=cmd", "＝1+1", "|calc", "\n=1"].each { assert ctl.send(:safe, _1).start_with?("'"), _1.inspect }
    ["Rs 100", "Payment to Shop", "50% off"].each { assert_equal _1, ctl.send(:safe, _1) }
  end
end
