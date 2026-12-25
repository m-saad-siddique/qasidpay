require "test_helper"

# W8 load finding: on a busy host a transfer ran longer than Idempotency::LOCK_TTL (30 s); the client's
# retry with the SAME key took the "expired" key over and ran the block again while the first run was
# still going -> one key, two transfers (soak run, docs/upgrade/W8-parts/load.md). Real threads, real
# connections, real commits.
class W8LoadIdempotencyTest < ActiveSupport::TestCase
  self.use_transactional_tests = false

  teardown { IdempotencyKey.where("key LIKE 'w8-load-%'").delete_all }

  def with_ttl(t)
    old = Idempotency::LOCK_TTL
    Idempotency.send(:remove_const, :LOCK_TTL); Idempotency.const_set(:LOCK_TTL, t)
    yield
  ensure
    Idempotency.send(:remove_const, :LOCK_TTL); Idempotency.const_set(:LOCK_TTL, old)
  end

  test "a retry after the lease expired does NOT run the block again while the first run is still going" do
    runs = Concurrent::AtomicFixnum.new(0)
    started = Concurrent::CountDownLatch.new(1)
    with_ttl(0.2.seconds) do
      slow = Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          Idempotency.run(scope: "user:w8", key: "w8-load-slow-1", fingerprint: "fp") do
            runs.increment; started.count_down
            sleep 1.0                       # longer than the lease: the old code let the retry take over here
            [201, { "id" => "first" }]
          end
        end
      end
      started.wait(5)
      sleep 0.4                             # lease (0.2 s) has expired, first run still in progress
      retry_res = ActiveRecord::Base.connection_pool.with_connection do
        Idempotency.run(scope: "user:w8", key: "w8-load-slow-1", fingerprint: "fp") { runs.increment; [201, { "id" => "second" }] }
      end
      assert_equal 409, retry_res.status, "a live owner keeps the key: the retry must be told 'in progress'"
      first = slow.value
      assert_equal 201, first.status
      assert_equal 1, runs.value, "the block ran twice for one key (double post)"
      replay = Idempotency.run(scope: "user:w8", key: "w8-load-slow-1", fingerprint: "fp") { runs.increment; [201, {}] }
      assert replay.replayed
      assert_equal({ "id" => "first" }, replay.body)
      assert_equal 1, runs.value
    end
  end

  test "a crashed owner (transaction rolled back) still lets a retry take over after the lease" do
    with_ttl(0.2.seconds) do
      assert_raises(RuntimeError) do
        Idempotency.run(scope: "user:w8", key: "w8-load-crash-1", fingerprint: "fp") { raise "boom" }
      end
      # the failed run released its key: a retry runs at once
      res = Idempotency.run(scope: "user:w8", key: "w8-load-crash-1", fingerprint: "fp") { [201, { "id" => "ok" }] }
      assert_equal 201, res.status
      refute res.replayed
      # a key left "started" by a process that died (no release ran): taken over once the lease expired
      IdempotencyKey.create!(scope: "user:w8", key: "w8-load-dead-1", fingerprint: "fp", status: "started", locked_until: 1.second.ago)
      res = Idempotency.run(scope: "user:w8", key: "w8-load-dead-1", fingerprint: "fp") { [201, { "id" => "recovered" }] }
      assert_equal 201, res.status
      assert_equal "finished", IdempotencyKey.find_by!(scope: "user:w8", key: "w8-load-dead-1").status
    end
  end

  test "parallel retries of one key: exactly one execution" do
    runs = Concurrent::AtomicFixnum.new(0)
    gate = Concurrent::CountDownLatch.new(1)
    with_ttl(0.1.seconds) do
      threads = 12.times.map do |i|
        Thread.new do
          ActiveRecord::Base.connection_pool.with_connection do
            gate.wait
            sleep(i * 0.05)
            r = Idempotency.run(scope: "user:w8", key: "w8-load-par-1", fingerprint: "fp") { runs.increment; sleep 0.5; [201, { "id" => "x" }] }
            r.replayed ? :replayed : r.status
          end
        end
      end
      gate.count_down
      statuses = threads.map(&:value)
      assert_equal 1, runs.value
      assert_equal 1, statuses.count(201), statuses.inspect
      assert(statuses.all? { [201, 409, :replayed].include?(_1) }, statuses.inspect)
    end
  end
end
