require "test_helper"

# W8 harness (az-login FAIL in `bin/redteam all`): appsec's sign-in attacks used up the attacker
# box's Rails `rate_limit` budget on SessionsController (kept in Solid Cache, not Rack::Attack),
# so authz's honest persona logins straight after were bounced to /session/new. The fixtures
# script that runs before every suite must reset ALL three counter stores.
class W8RedteamHarnessTest < ActiveSupport::TestCase
  FIXTURES = Rails.root.join("redteam/fixtures.rb")

  test "fixtures reset Rack::Attack, BotGuard and the Rails rate_limit counters before every suite" do
    src = FIXTURES.read
    assert_includes src, "Rack::Attack.cache.store.clear"
    assert_includes src, "BotGuard.reset!"
    assert_match(/SolidCache::Entry\.where\("key LIKE \?", "%:rate-limit:%"\)\.delete_all/, src)
  end

  test "the sign-in rate limit itself stays in place (the harness resets counters, it never removes limits)" do
    assert_match(/rate_limit to: 10, within: 3\.minutes, only: :create/, Rails.root.join("app/controllers/sessions_controller.rb").read)
  end

  # authz oracle FAIL "changed: notification": the push job stamps Notification#pushed_at a few
  # seconds after the pre-script snapshot. Delivery bookkeeping is not a state change by an attacker.
  test "the authz oracle ignores delivery bookkeeping (pushed_at) but still fingerprints read_at" do
    # the pre-script and the oracle must fingerprint with the SAME column list, or every run differs
    pre, post = %w[authz.pre.rb authz.rb].map { Rails.root.join("redteam/checks", _1).read[/^VOLATILE = .+$/] }
    assert_equal pre, post
    volatile = Regexp.new(post[/VOLATILE = \/(.+)\/$/, 1])
    assert_match volatile, "pushed_at"
    assert_no_match volatile, "read_at"
    assert_no_match volatile, "status"
  end

  # full ci: 7 x W4GatewayTest failed on "entry 7 (rewritten-by-insider) hash mismatch" - the layers
  # suite's database-owner phase (redteam/ci/layers.rb) left its tampered rows in the ci TEST database.
  test "the layers ci phase cleans the test database after its tamper drills, not only before" do
    src = Rails.root.join("redteam/ci/layers.rb").read
    assert_match(/at_exit do\n  raw\("TRUNCATE \#\{tables\.join/, src)
  end
end
