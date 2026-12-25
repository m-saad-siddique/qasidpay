require "test_helper"
require "socket"

# W8 load (spike drill ld-02): with no admission control a spike queued for minutes. A request
# that already waited past its budget is shed with 503 + Retry-After BEFORE any app code runs,
# and the same Idempotency-Key then works normally (nothing was claimed or posted).
class W8LoadSheddingTest < ActionDispatch::IntegrationTest
  setup do
    @a, @to = user, user
    fund(@a, 1_000_00, mode: "test")
    @h = { "Authorization" => "Bearer #{@a.sessions.create!(ip_address: "t", user_agent: "t").signed_id(purpose: :api, expires_in: 1.hour)}" }
  end
  teardown { W8::LoadShedder.accept_queue_reader = nil; W8::LoadShedder.backlog_reader = nil }

  def stamp(ms_ago) = "t=#{((Time.now.to_f * 1000) - ms_ago).round}"

  test "a money request that queued past the budget is shed; the same key then posts exactly once" do
    key = SecureRandom.uuid
    body = { to: @to.email_address, amount: "10000", mode: "test" }
    post api_v1_transfers_path, params: body, headers: @h.merge("Idempotency-Key" => key, "X-Request-Start" => stamp(5_000))
    assert_response :service_unavailable
    assert_equal "1", response.headers["retry-after"]
    assert_equal "queue_time", response.headers["x-load-shed"]
    assert_equal "overloaded", response.parsed_body.dig("error", "code")
    assert_equal 0, Transfer.where(sender: @a).count
    assert_equal 0, IdempotencyKey.where(key:).count, "a shed request must not claim the key"

    post api_v1_transfers_path, params: body, headers: @h.merge("Idempotency-Key" => key, "X-Request-Start" => stamp(5))
    assert_response :created
    post api_v1_transfers_path, params: body, headers: @h.merge("Idempotency-Key" => key)
    assert_response :created
    assert_equal "true", response.headers["Idempotent-Replayed"]
    assert_equal 1, Transfer.where(sender: @a).count
  end

  test "a deep accept queue sheds; a normal one does not; /up is never shed" do
    W8::LoadShedder.accept_queue_reader = -> { 10_000 }
    shedder = W8::LoadShedder.new(->(_) { [200, {}, ["ok"]] }, queue_ms: 2000, accept_queue: 256)
    status, headers, = shedder.call(Rack::MockRequest.env_for("/api/v1/balance"))
    assert_equal 503, status
    assert_equal "accept_queue", headers["x-load-shed"]
    assert_equal 200, shedder.call(Rack::MockRequest.env_for("/up")).first
    W8::LoadShedder.accept_queue_reader = -> { 3 }
    shedder = W8::LoadShedder.new(->(_) { [200, {}, ["ok"]] }, queue_ms: 2000, accept_queue: 256)
    assert_equal 200, shedder.call(Rack::MockRequest.env_for("/api/v1/balance")).first
    W8::LoadShedder.backlog_reader = -> { 150 }   # keep-alive requests waiting for a thread in this worker (budget 100)
    status, headers, = shedder.call(Rack::MockRequest.env_for("/wallet"))
    assert_equal 503, status
    assert_equal "worker_backlog", headers["x-load-shed"]
  end

  test "forged or skewed X-Request-Start values are ignored, and the usual units are understood" do
    s = W8::LoadShedder.new(->(_) { [200, {}, []] })
    now = Time.now.to_f
    assert_nil s.queue_time_ms("HTTP_X_REQUEST_START" => "t=#{((now + 60) * 1000).round}")    # future
    assert_nil s.queue_time_ms("HTTP_X_REQUEST_START" => "t=1")                                # absurd
    assert_nil s.queue_time_ms("HTTP_X_REQUEST_START" => "t=abc; DROP")
    assert_in_delta 3000, s.queue_time_ms("HTTP_X_REQUEST_START" => "t=#{((now - 3) * 1000).round}"), 200       # ms
    assert_in_delta 3000, s.queue_time_ms("HTTP_X_REQUEST_START" => format("%.3f", now - 3)), 200               # s
    assert_in_delta 3000, s.queue_time_ms("HTTP_X_REQUEST_START" => "t=#{((now - 3) * 1_000_000).round}"), 200  # µs
  end

  test "the accept-queue reader sees real queued connections on a Linux listener" do
    skip "TCP_INFO is Linux-only" unless defined?(Socket::TCP_INFO) && RUBY_PLATFORM.include?("linux")
    srv = TCPServer.new("127.0.0.1", 0)
    srv.listen(64)
    clients = Array.new(7) { TCPSocket.new("127.0.0.1", srv.addr[1]) }
    assert_equal 7, W8::LoadShedder.queue_length(srv)
    srv.accept.close
    assert_equal 6, W8::LoadShedder.queue_length(srv)
  ensure
    clients&.each(&:close)
    srv&.close
  end

  test "Caddy stamps X-Request-Start, and the app processes restart after a crash" do
    caddy = Rails.root.join("deploy/Caddyfile").read
    assert_match(/header_up X-Request-Start "t=\{time\.now\.unix_ms\}"/, caddy)
    compose = YAML.load_file(Rails.root.join("compose.yaml"), aliases: true)
    %w[web jobs pgbouncer].each do |svc|
      s = compose.dig("services", svc)
      assert_equal true, s["init"], "#{svc}: init must be PID 1 so a crashed process ends the container"
      assert_includes %w[unless-stopped always on-failure], s["restart"], "#{svc}: restart policy"
    end
  end
end
