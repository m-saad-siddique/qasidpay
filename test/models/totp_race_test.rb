require "test_helper"

# W6: a TOTP code must work exactly once, even when two requests present it at the same
# instant (real threads, real commits). The legacy check-then-update is replayed here to
# prove the race; User#verify_totp! uses an atomic conditional UPDATE instead.
class TotpRaceTest < ActiveSupport::TestCase
  self.use_transactional_tests = false
  N = 8

  teardown { User.where("email_address LIKE '%@test.pk'").delete_all }

  def race(user_id)
    barrier = Concurrent::CyclicBarrier.new(N)
    N.times.map do
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          u = User.find(user_id)
          yield u, barrier
        end
      end
    end.map(&:value)
  end

  test "legacy check-then-update accepts the same code more than once (the bug)" do
    u = user.tap { _1.update!(totp_secret: ROTP::Base32.random, totp_enabled: true) }
    code = u.totp.now
    results = race(u.id) do |x, barrier|
      step = x.totp.verify(code, drift_behind: 30, after: x.last_totp_step ? Time.at(x.last_totp_step) : nil)
      barrier.wait(5)                     # every request has checked before anyone writes
      step ? (x.update_column(:last_totp_step, step); true) : false
    end
    assert_operator results.count(true), :>, 1, "the old pattern lets a replayed code through"
  end

  test "verify_totp! accepts a code exactly once under a parallel burst, and never again" do
    u = user.tap { _1.update!(totp_secret: ROTP::Base32.random, totp_enabled: true) }
    code = u.totp.now
    results = race(u.id) { |x, barrier| barrier.wait(5); x.verify_totp!(code) }
    assert_equal 1, results.count(true), results.inspect
    refute User.find(u.id).verify_totp!(code), "a used code stays used"
  end
end
