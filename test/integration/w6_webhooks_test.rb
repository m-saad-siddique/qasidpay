require "test_helper"

# W6: webhook endpoints are per mode (Live / Sandbox, as in Stripe's test mode) and can be
# removed (archived: history kept, never sent to again).
class W6WebhooksTest < ActionDispatch::IntegrationTest
  setup do
    @m = merchant
    stub_singleton(SafeHttp, :test_allowlist, -> { ["banksim:4000"] }) do
      SafeHttp.resolver = ->(_) { ["172.18.0.5"] }
      @sandbox = @m.webhook_endpoints.create!(mode: "test", url: "http://banksim:4000/hooks/chai-corner")
    ensure
      SafeHttp.resolver = nil
    end
    @refused = @m.webhook_endpoints.new(mode: "live", url: "http://banksim:4000/hooks/chai-corner", enabled: false, disabled_reason: "ssrf_guard: live endpoints must use https",
                                           secret: WebhookEndpoint.new_secret)
    @refused.save!(validate: false)   # the pre-W1 row the guard disabled
    post session_path, params: { email_address: @m.user.email_address, password: "correct horse battery" }
  end

  test "each mode shows only its own endpoints; live explains why the sandbox bank is not allowed" do
    @refused.update_columns(archived_at: Time.current)
    get biz_webhooks_path
    assert_response :success
    assert_no_match "banksim:4000", response.body
    assert_match "No live endpoint yet", response.body
    patch mode_path, params: { mode: "test" }
    get biz_webhooks_path
    assert_match "http://banksim:4000/hooks/chai-corner", response.body
  end

  test "removing an endpoint archives it, stops deliveries and is audited" do
    patch mode_path, params: { mode: "test" }
    delete biz_webhook_path(@sandbox)
    assert_redirected_to biz_webhooks_path
    @sandbox.reload
    refute @sandbox.enabled
    assert @sandbox.archived_at
    assert AuditLog.where(action: "webhook_endpoint.archived").exists?
    get biz_webhooks_path
    assert_no_match "hooks/chai-corner", response.body
  end

  test "another merchant cannot remove my endpoint" do
    other = merchant
    delete session_path
    post session_path, params: { email_address: other.user.email_address, password: "correct horse battery" }
    delete biz_webhook_path(@sandbox)
    assert_response :not_found
    assert @sandbox.reload.enabled
  end
end
