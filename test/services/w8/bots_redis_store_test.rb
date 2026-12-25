require "test_helper"

# W8 bots regression (found by redteam/suites/bots.rb st-01): with the PRODUCTION store (Redis),
# BotGuard counters read back 0 - INCRBY stores a bare integer and the deserialising read_multi
# dropped it, so "PoW after 3 failures" never triggered. MemoryStore (tests) hid the bug, so this
# test runs against the real Redis service (db 15) when it is reachable. Each test gets its OWN
# namespace (bots-test:<random>, still inside the ci ACL user's ~bots-test:* keys): several ci
# runs share that Redis, and another run's `clear` wiped the counters mid-test (flaky 0 != 3).
class W8BotsRedisStoreTest < ActiveSupport::TestCase
  setup do
    @redis = ActiveSupport::Cache::RedisCacheStore.new(url: SecureBoot::RedisUrl.call(db: 15, base: "redis://redis:6379/0"),   # W8 appsec: ACL user "ci"
                                                       namespace: "bots-test:#{SecureRandom.hex(6)}", reconnect_attempts: 0,
                                                       connect_timeout: 0.5, read_timeout: 0.5, write_timeout: 0.5)
    begin
      @redis.redis.then { _1.ping }
    rescue StandardError => e
      skip "redis not reachable from this test box (#{e.class})"
    end
    @redis.clear
    @orig = BotGuard.instance_variable_get(:@store)
    BotGuard.instance_variable_set(:@store, @redis)
  end

  teardown do
    BotGuard.instance_variable_set(:@store, @orig) if defined?(@orig)
    @redis&.clear
  end

  test "counters bumped in Redis are read back (raw read)" do
    3.times { BotGuard.login_failed!(ip: "9.9.9.9", email: "r@x.pk") }
    assert_equal 3, BotGuard.count("lf_ip", "9.9.9.9", 15)
    BotGuard.with_enforcement { assert_equal BotGuard::POW_BASE_BITS, BotGuard.login_pow_bits(ip: "9.9.9.9", email: "other@x.pk") }
  end

  test "blocks work on Redis" do
    BotGuard.block!("9.9.9.8", reason: "test")
    assert BotGuard.with_enforcement { BotGuard.blocked?("9.9.9.8") }
    refute BotGuard.with_enforcement { BotGuard.blocked?("9.9.9.7") }
  end
end
