require "test_helper"

# W3: transactional outbox swept in batches (webhook fan-out + live notifications).
class OutboxTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper
  include Stubbing
  self.use_transactional_tests = false

  teardown do
    conn = ActiveRecord::Base.connection
    %w[postings journal_entries ledger_blocks balance_checkpoints audit_logs].each { |t| conn.execute("ALTER TABLE #{t} DISABLE TRIGGER USER") }
    conn.execute("TRUNCATE webhook_deliveries, webhook_endpoints, events, notifications, postings, journal_entries, ledger_blocks, balance_checkpoints, " \
                 "payment_intents, transfers, idempotency_keys, audit_logs, accounts, merchants, sessions, users RESTART IDENTITY CASCADE")
    %w[postings journal_entries ledger_blocks balance_checkpoints audit_logs].each { |t| conn.execute("ALTER TABLE #{t} ENABLE TRIGGER USER") }
  end

  setup do
    @m = merchant
    @ep = @m.webhook_endpoints.new(mode: "test", url: "https://hooks.shop.test/qasidpay", secret: WebhookEndpoint.new_secret)
    @ep.save!(validate: false)   # SafeHttp's DNS vetting is covered by safe_http_test; HTTP is stubbed here
  end

  def emit(n, object: nil) = n.times.map { |i| Event.emit!("payment_intent.succeeded", mode: "test", merchant: @m, data: { id: object || "pi_#{i}", i: }) }

  test "no job per event or notification; one sweep fans out a whole batch in order" do
    clear_enqueued_jobs
    events = emit(5)
    Notification.notify!(user, "payment", "Paid")
    assert_empty enqueued_jobs
    assert_equal 5, Outbox.fan_out!
    assert_equal 0, Outbox.fan_out!, "marked done in the same transaction"
    ds = WebhookDelivery.where(webhook_endpoint: @ep).order(:id)
    assert_equal events.map(&:id), ds.map(&:event_id), "deliveries follow event order"
    assert Event.where(id: events.map(&:id)).all? { _1.fanned_out_at }
  end

  test "two sweepers at once never fan out an event twice (SKIP LOCKED + unique index)" do
    emit(300)
    gate = Concurrent::CountDownLatch.new(1)
    counts = 2.times.map { Thread.new { ActiveRecord::Base.connection_pool.with_connection { gate.wait; Outbox.fan_out!(limit: 200) + Outbox.fan_out!(limit: 200) } } }
    gate.count_down
    assert_equal 300, counts.sum(&:value)
    assert_equal 300, WebhookDelivery.count
  end

  test "per endpoint and object: a failing delivery holds back only its own object's later events" do
    emit(3, object: "pi_A")          # A0, A1, A2 - must arrive in this order
    Event.emit!("payment_intent.succeeded", mode: "test", merchant: @m, data: { id: "pi_B", i: 9 })
    Outbox.fan_out!
    a0, a1, a2, b = WebhookDelivery.order(:id).to_a
    sent = []
    codes = [500, 200, 200, 200, 200]   # A0 fails first
    stub_singleton(SafeHttp, :post, ->(_url, body, *_rest, **_kw) { sent << JSON.parse(body)["data"]["i"]; codes.shift }) do
      Outbox.drain_endpoint!(@ep.id)
      assert_equal [0, 9], sent, "A0 failed -> A1/A2 wait; B is a different object and goes out"
      assert_equal %w[pending pending pending delivered], [a0, a1, a2, b].map { _1.reload.status }
      assert_nil Outbox.claim_next!(@ep.id), "A0 is in back-off: nothing of pi_A may jump the queue"
      a0.update_columns(next_attempt_at: 1.second.ago)   # back-off over
      Outbox.drain_endpoint!(@ep.id)
    end
    assert_equal [0, 9, 0, 1, 2], sent
    assert_equal %w[delivered delivered delivered], [a0, a1, a2].map { _1.reload.status }
    assert_equal 2, a0.attempts
  end

  test "several runners drain one endpoint in parallel without sending anything twice" do
    10.times { |o| emit(3, object: "pi_#{o}") }
    Outbox.fan_out!
    sent = Concurrent::Array.new
    stub_singleton(SafeHttp, :post, ->(_url, body, *_rest, **_kw) { sent << JSON.parse(body)["data"]["id"] + ":" + JSON.parse(body)["data"]["i"].to_s; 200 }) do
      4.times.map { Thread.new { ActiveRecord::Base.connection_pool.with_connection { Outbox.drain_endpoint!(@ep.id) } } }.each(&:join)
    end
    assert_equal 30, sent.size
    assert_equal sent.uniq.size, sent.size
    10.times { |o| assert_equal %W[pi_#{o}:0 pi_#{o}:1 pi_#{o}:2], sent.select { _1.start_with?("pi_#{o}:") } }
    assert_equal 30, WebhookDelivery.where(status: "delivered").count
  end

  test "a crash after claiming (lease) is retried once the lease expires" do
    emit(1)
    Outbox.fan_out!
    id = Outbox.claim_next!(@ep.id)
    assert id
    assert_nil Outbox.claim_next!(@ep.id), "leased"
    WebhookDelivery.where(id:).update_all(locked_until: 1.second.ago)   # the runner died
    assert_equal id, Outbox.claim_next!(@ep.id)
  end

  test "notifications are pushed in a batch, once" do
    u = user
    3.times { |i| Notification.notify!(u, "payment", "N#{i}") }
    assert_equal 3, Outbox.push_notifications!
    assert_equal 0, Outbox.push_notifications!
    assert Notification.where(user: u).all? { _1.pushed_at }
  end

  test "OutboxJob runs a short sweep loop and hands due endpoints to WebhookEndpointJob" do
    emit(2)
    clear_enqueued_jobs
    OutboxJob.perform_now(run_for: 0.2)
    assert_equal 2, WebhookDelivery.count
    assert_equal [[@ep.id]], enqueued_jobs.select { _1["job_class"] == "WebhookEndpointJob" }.map { _1["arguments"] }.uniq
  end
end
