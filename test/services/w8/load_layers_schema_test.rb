require "test_helper"

# W8 load finding: LayersSchema.ready? stamped its 30 s negative cache BEFORE its query ran, so a
# thread that arrived while another thread's boot-time check was in flight got `false` and every W8
# layers control (signed audit record in Ledger.post!, money-out freeze, merchant breaker) was skipped.
class W8LoadLayersSchemaTest < ActiveSupport::TestCase
  self.use_transactional_tests = false
  def reset = %i[@ready @checked_at].each { LayersSchema.instance_variable_set(_1, nil) }   # works on the pre-fix code too (A/B)
  setup { reset }
  teardown { reset }

  test "a thread arriving while the first check is still running does not get a false 'not migrated'" do
    in_query = Concurrent::CountDownLatch.new(1)
    release = Concurrent::CountDownLatch.new(1)
    slow = Thread.new do
      ActiveRecord::Base.connection_pool.with_connection do |c|
        orig = c.method(:select_value)
        c.define_singleton_method(:select_value) { |*a, **k| in_query.count_down; release.wait(5); orig.call(*a, **k) }
        LayersSchema.ready?
      ensure
        c.singleton_class.send(:remove_method, :select_value)
      end
    end
    assert in_query.wait(5)
    other = Thread.new { ActiveRecord::Base.connection_pool.with_connection { LayersSchema.ready? } }.value
    release.count_down
    assert slow.value, "first check"
    assert other, "a second thread got false while the first check was in flight (W8 controls skipped)"
  end

  test "a completed negative check is cached for 30 s, then re-checked" do
    LayersSchema.instance_variable_set(:@ready, false)
    LayersSchema.instance_variable_set(:@checked_at, Process.clock_gettime(Process::CLOCK_MONOTONIC))
    refute LayersSchema.ready?
    LayersSchema.instance_variable_set(:@checked_at, Process.clock_gettime(Process::CLOCK_MONOTONIC) - 31)
    assert LayersSchema.ready?   # the ci schema has the layers tables
  end
end
