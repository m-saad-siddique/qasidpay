require "test_helper"
require Rails.root.join("redteam/lib/appsec/fuzz_engine").to_s

# W8 appsec: the JSON API fuzzer, in-process, guided by REAL line coverage.
#
# The black-box suite (redteam/suites/fuzz.rb, bin/redteam fuzz) is guided by response
# signatures. Here the same engine (redteam/lib/appsec/fuzz_engine.rb) drives the app inside
# the test process and keeps an input when it executed a line of app/ code no earlier input
# reached. Line coverage comes from targeted TracePoints on every method of the API
# controllers + the models/services they call (Ruby's Coverage module only instruments files
# loaded after Coverage.start, and the test env eager-loads everything first).
#
#   FUZZ_RUNS=5000 FUZZ_SEED=42 bin/rails test test/integration/w8_appsec_fuzz_test.rb
#
# Properties: no unrescued exception (= HTTP 500 in production), every /api error is the
# JSON {error:{type,message}} shape, no stack trace / SQL / class names in a body, and NO
# journal entry is written by a request that was refused (4xx) - the persona IS funded here,
# so a valid request can move money and an invalid one must not.
# The regression tests at the top pin each crash the fuzzer found (all were HTTP 500).
class W8AppsecFuzzTest < ActionDispatch::IntegrationTest
  setup do
    @m = merchant(fee_bps: 0)
    _, @key = ApiKey.issue!(merchant: @m, mode: "test")
    @h = { "Authorization" => "Bearer #{@key}" }
    @saved_detail = Rails.application.env_config["action_dispatch.show_detailed_exceptions"]
    Rails.application.env_config["action_dispatch.show_detailed_exceptions"] = false   # as in production
  end

  teardown { Rails.application.env_config["action_dispatch.show_detailed_exceptions"] = @saved_detail }

  def idem = @h.merge("Idempotency-Key" => SecureRandom.uuid)

  def assert_api_error(status, code = nil)
    assert_response status
    err = response.parsed_body["error"]
    assert_kind_of Hash, err, response.body
    assert_kind_of String, err["type"]
    assert_kind_of String, err["message"]
    assert_equal code, err["code"] if code
    refute_match FuzzEngine::LEAK, response.body
  end

  # ---------------------------------------------------------------- regressions (each was a 500)
  test "a nested amount is a 400, not Integer(Parameters) -> 500" do
    post api_v1_payment_intents_path, params: "amount[x]=1", headers: idem
    assert_api_error 400, "parameter_invalid"
    post api_v1_payouts_path, params: "amount[x]=4748&method=standard", headers: idem
    assert_api_error 400, "parameter_invalid"
    post api_v1_plans_path, params: { name: "x", amount: [1] }, headers: idem
    assert_api_error 400, "parameter_invalid"
  end

  test "a hash/array cursor or limit is a 400 (was: can't cast Parameters / undefined method to_i)" do
    get api_v1_payment_intents_path, params: { starting_after: { a: "b" } }, headers: @h
    assert_api_error 400, "parameter_invalid"
    get api_v1_plans_path, params: { ending_before: ["x"] }, headers: @h
    assert_api_error 400, "parameter_invalid"
    get "/api/v1/connect/transfers?limit%5B%24ne%5D=2147483648", headers: @h
    assert_api_error 400, "parameter_invalid"
  end

  test "out-of-range numbers and timestamps are 400s (RangeError / PG::DatetimeFieldOverflow)" do
    post api_v1_plans_path, params: { name: "x", amount: 100, interval_count: "9" * 30 }, headers: idem
    assert_api_error 400
    post api_v1_test_clocks_path, params: { frozen_time: "9" * 30 }, headers: @h
    assert_api_error 400, "parameter_invalid"
    get api_v1_events_path, params: { created_gte: "99999999999999999999" }, headers: @h
    assert_api_error 400, "parameter_invalid"
    post api_v1_payment_links_path, params: { description: "x", expires_at: 2**40 }, headers: idem
    assert_api_error 400, "parameter_invalid"
  end

  test "a NUL character never reaches Postgres (jsonb invoice lines -> PG::UntranslatableCharacter)" do
    body = { lines: [{ description: "a\u0000b", amount: 100 }], due_date: (Date.current + 7).iso8601, customer_email: "a@b.pk" }.to_json
    post api_v1_invoices_path, params: body, headers: idem.merge("Content-Type" => "application/json")
    assert_api_error 400, "parameter_invalid"
    assert_equal 0, @m.invoices.count
  end

  test "an object where a string belongs is refused, not stored as '#<ActionController::Parameters ...>'" do
    post api_v1_accounts_path, params: "name=Sub&email%5B%5D%5Ba%5D=x", headers: idem
    assert_api_error 400, "parameter_invalid"
    assert_equal 0, @m.connected_accounts.count
  end

  test "JSON decimals are refused instead of silently truncated (100.7 paisa -> 100)" do
    post api_v1_payment_intents_path, params: { amount: 100.7 }.to_json, headers: idem.merge("Content-Type" => "application/json")
    assert_api_error 400, "parameter_invalid"
    assert_equal 0, @m.payment_intents.count
  end

  test "an unknown plan interval is a 400 (the DB CHECK plan_interval_valid used to answer with a 500)" do
    post api_v1_plans_path, params: { name: "x", amount: 100, interval: "fortnight" }, headers: idem
    assert_api_error 400
    assert_equal 0, @m.plans.count
  end

  test "a plan below Rs 1 is a 400 (the DB CHECK plan_amount_min used to answer amount=99 with a 500)" do
    post api_v1_plans_path, params: { name: "x", amount: 99 }.to_json, headers: idem.merge("Content-Type" => "application/json")
    assert_api_error 400
    assert_equal 0, @m.plans.count
  end

  test "integers are base 10 only: '0100' (Kernel#Integer: octal 64) and hex/binary/underscore forms are refused" do
    body = { lines: [{ description: "x", amount: "00000000100" }], due_date: (Date.current + 7).iso8601, customer_email: "a@b.pk" }.to_json
    post api_v1_invoices_path, params: body, headers: idem.merge("Content-Type" => "application/json")
    assert_api_error 400, "parameter_invalid"
    assert_equal 0, @m.invoices.count
    %w[0100 0x64 0b11 1_000 1e3 +100].each do |v|
      post api_v1_payment_intents_path, params: { amount: v }, headers: idem
      assert_api_error 400, "parameter_invalid"
      post api_v1_plans_path, params: { name: "p", amount: 100, interval_count: v }, headers: idem
      assert_api_error 400, "parameter_invalid"
    end
    assert_equal 0, @m.payment_intents.count
    post api_v1_payment_intents_path, params: { amount: "100" }, headers: idem
    assert_response :created
  end

  test "a malformed multipart body is a 400 in the API shape (Rack::Multipart::BoundaryTooLongError was a 500)" do
    post "/api/v1/payment_intents/pi_x/cancel", params: "a=1", headers: idem.merge("Content-Type" => "multipart/form-data; boundary=x")
    assert_api_error 400
    # raised inside Rack::MethodOverride (before Rails' ShowExceptions): Puma's bare "500 lowlevel error" before W8
    # > Rack's 16 KB boundary search limit
    post "/api/v1/transfers", params: "to=%40x&note=#{'a' * 17_000}", headers: idem.merge("Content-Type" => "multipart/form-data; boundary=x")
    assert_api_error 400
    post "/session", params: "a=#{'b' * 20_000}", headers: { "Content-Type" => "multipart/form-data; boundary=x" }
    assert_response 400
  end

  test "a broken multipart body that is parsed INSIDE the stack is a 400, not Rails' failsafe 500" do
    # the fuzzer's case: multipart/form-data without a usable boundary on a route whose params are
    # parsed after ShowExceptions; ShowExceptions then re-parsed the body to pick an error format
    # and died ("Error during failsafe response: multipart boundary not found within limit")
    post "/api/v1/payment_links", params: "--x\r\n" + ("a" * 20_000), headers: idem.merge("Content-Type" => "multipart/form-data; boundary=x")
    assert_includes [400, 413], response.status
    refute_equal 500, response.status
    get "/wallet", params: nil, headers: { "Content-Type" => "multipart/form-data; boundary=x" }, env: { "RAW_POST_DATA" => "--x\r\n" + ("b" * 20_000) }
    refute_equal 500, response.status
    # bin/redteam fuzz (2026-12-21): an UNROUTED verb (PUT /subscriptions) never parses the body
    # in the app; the RoutingError sent ShowExceptions to re-read the 100 KB body for the error
    # format -> plaintext failsafe 500. The guard inside ShowExceptions now parses it first.
    body = "limit=1&" + Array.new(2000) { "lines%5B%5D%5Bdescription%5D=x&lines%5B%5D%5Bamount%5D=1" }.join("&")
    put "/api/v1/subscriptions", params: body, headers: idem.merge("Content-Type" => "multipart/form-data; boundary=x")
    assert_api_error 400, "parameters_unparseable"
  end

  test "an invoice-number collision is retried in a savepoint, not a 500 (bin/redteam fuzz: concurrent POST /invoices)" do
    body = { lines: [{ description: "x", amount: 500 }], due_date: (Date.current + 7).iso8601 }
    post api_v1_invoices_path, params: body, as: :json, headers: idem
    assert_response :created
    taken = Invoice.where(merchant: @m).sole.number
    calls = 0
    real = Invoice.method(:next_number)
    # a concurrent request took the number between our read and our INSERT (minitest 6 has no #stub)
    Invoice.define_singleton_method(:next_number) { |m| (calls += 1) == 1 ? taken : real.call(m) }
    begin
      post api_v1_invoices_path, params: body, as: :json, headers: idem
    ensure
      Invoice.define_singleton_method(:next_number, real)   # restore the original
    end
    assert_response :created   # was PG::InFailedSqlTransaction (the retry ran in the aborted transaction)
    assert_equal 2, calls
    assert_equal 2, Invoice.where(merchant: @m).distinct.count(:number)
  end

  test "invoice numbers continue after a gap instead of repeating one (count + 1 did)" do
    Invoice.create!(merchant: @m, mode: "test", number: "QP-#{@m.id}-00007", amount_minor: 100, status: "open",
                    line_items: [{ "description" => "x", "amount" => 100 }], due_date: Date.current)
    assert_equal "QP-#{@m.id}-00008", Invoice.next_number(@m)
  end

  test "a non-UTF-8 QasidPay-Version header is a 400 (the echo used to crash the JSON render)" do
    get api_v1_payment_intents_path, headers: @h.merge("QasidPay-Version" => "\xF0\x9F\x98".b)
    assert_api_error 400
  end

  test "errors raised outside the controllers use the API error shape" do
    post api_v1_payment_intents_path, params: '{"amount":', headers: idem.merge("Content-Type" => "application/json")
    assert_api_error 400, "parameters_unparseable"
    get "/api/v1/payment_links?#{'a' + '[a]' * 200}=1", headers: @h
    assert_api_error 400, "parameters_unparseable"
    get "/api/v1/payment_links?starting_after=%ff%fe", headers: @h
    assert_api_error 400, "parameters_unparseable"
    get "/api/v1/nope", headers: @h
    assert_api_error 404, "resource_missing"
    put api_v1_payment_intents_path, headers: @h
    assert_api_error 404, "resource_missing"
  end

  test "documented nesting still works (metadata, transfer_data, lines, expand) and mobile controllers are exempt" do
    post api_v1_payment_intents_path, params: { amount: 500, metadata: { order: "42" } }, headers: idem
    assert_response :created
    post api_v1_invoices_path, params: { lines: [{ description: "Logo", amount: 100 }], due_date: (Date.current + 7).iso8601, customer_email: "a@b.pk" }, headers: idem
    assert_response :created
    get api_v1_refunds_path, params: { expand: ["payment_intent"] }, headers: @h
    assert_response :success
    assert Api::V1::Mobile::BaseController.new.send(:param_guard_exempt?) if defined?(Api::V1::Mobile::BaseController)
  end

  def scrub(x)
    case x
    when Hash then x.to_h { [_1, scrub(_2)] }
    when Array then x.map { scrub(_1) }
    when String then x.dup.force_encoding(Encoding::UTF_8).scrub("?")
    else x
    end
  end

  # ---------------------------------------------------------------- the coverage-guided fuzz run
  class LineCoverage
    attr_reader :seen

    def initialize(root)
      @root = root.to_s
      @seen = Set.new
      @hits = Set.new
      @tps = []
    end

    def targets
      ctrls = Api::V1.constants.map { Api::V1.const_get(_1) }.select { _1.is_a?(Class) && _1 <= Api::V1::BaseController }
      others = [ApiParamGuard, Idempotency, ApiKey, Session, PaymentsService, ConnectService, DisputesService, SubscriptionsService,
                InvoicesService, PayoutsService, TransfersService, PaymentIntent, PaymentLink, Plan, Invoice, Refund, Merchant, User, Ledger,
                ApiSpec, W8::ApiErrorsApp]
      (ctrls + others).flat_map do |mod|
        inst = (mod.instance_methods(false) + mod.private_instance_methods(false)).map { mod.instance_method(_1) }
        sing = (mod.singleton_methods(false)).map { mod.method(_1) }
        inst + sing
      end.select { _1.source_location&.first.to_s.start_with?(@root) }.uniq
    end

    def start!
      targets.each do |m|
        tp = TracePoint.new(:line) { |t| @hits << ((t.path.hash << 20) ^ t.lineno) }
        tp.enable(target: m)
        @tps << tp
      rescue ArgumentError, RuntimeError
        nil   # C methods / attr readers have no instruction sequence
      end
      @tps.size
    end

    def stop! = @tps.each(&:disable)

    # lines hit since the last call that were never hit before
    def take_new
      fresh = @hits - @seen
      @seen.merge(@hits)
      @hits = Set.new
      fresh.size
    end
  end

  test "coverage-guided fuzz of every API operation: no 500, JSON errors, refused requests move no money" do
    runs = Integer(ENV.fetch("FUZZ_RUNS", "1000"))
    seed = Integer(ENV.fetch("FUZZ_SEED", "20261221"))
    rng = Random.new(seed)
    customer = user("Fuzz Customer")
    peer = user("Fuzz Peer")
    fund(customer, 10_000_00, mode: "test")
    token = customer.sessions.create!(ip_address: "fuzz", user_agent: "fuzz", second_factor_passed: false, last_seen_at: Time.current)
                    .signed_id(purpose: :api, expires_in: 1.hour)
    _, live_key = ApiKey.issue!(merchant: @m, mode: "live")

    # seed objects (a paid intent so refunds/disputes paths are reachable)
    ids = Hash.new { |h, k| h[k] = [] }
    secrets = {}
    2.times do |i|
      post api_v1_payment_intents_path, params: { amount: 1_000 + i, capture_method: i.zero? ? "manual" : "automatic" }, headers: idem
      ids["payment_intents"] << response.parsed_body["id"]
      secrets[response.parsed_body["id"]] = response.parsed_body["client_secret"]
    end
    PaymentsService.confirm!(intent: PaymentIntent.find_by!(public_id: ids["payment_intents"].last), customer:)
    post api_v1_payment_links_path, params: { description: "l", amount: 1_500 }, headers: idem
    ids["payment_links"] << response.parsed_body["id"]
    post api_v1_plans_path, params: { name: "p", amount: 2_000 }, headers: idem
    ids["plans"] << response.parsed_body["id"]
    post api_v1_accounts_path, params: { name: "Sub" }, headers: idem
    ids["accounts"] << response.parsed_body["id"]
    post api_v1_test_clocks_path, params: { name: "c" }, headers: @h
    ids["test_clocks"] << response.parsed_body["id"]
    ids["events"] += Event.where(merchant: @m).limit(3).pluck(:public_id)
    ctx = { ids:, secrets:, handles: ["@#{peer.handle}", "@#{customer.handle}"], hashes: JournalEntry.where.not(entry_hash: nil).limit(2).pluck(:entry_hash) }

    # /mobile/* (W12) needs device-signed requests; the black-box suite fuzzes it and reports, ci stays on the gateway API
    ops = FuzzEngine.ops_from_openapi(JSON.parse(ApiSpec.document.to_json)).reject { _1.path.start_with?("/mobile") }
    by_key = ops.to_h { [_1.key, _1] }
    corpus = FuzzEngine::Corpus.new(ops, rng)
    ops.each { |op| 2.times { corpus.add(FuzzEngine.seed_input(op, ctx, rng)) } }
    tokens = { merchant: @key, user: token }

    cov = LineCoverage.new(Rails.root.join("app"))
    traced = cov.start!
    Rack::Attack.enabled = false   # in-process: thousands of requests per second on one key
    crashes, violations, money_moved = [], Hash.new(0), []
    statuses = Hash.new(0)
    growth = []
    begin
      runs.times do |n|
        op = n < 30 ? ops[n % ops.size] : corpus.pick_op
        parent = corpus.pick_parent(op.key)
        input = parent && rng.rand < 0.9 ? FuzzEngine.mutate(parent.input, by_key, ctx, rng) : FuzzEngine.seed_input(op, ctx, rng)
        input[:op] = op.key
        w = FuzzEngine.wire(input, by_key, tokens)
        w[:headers]["Authorization"] = "Bearer #{live_key}" if input[:auth] == :other_kind && op.auth == :merchant && rng.rand < 0.5
        before = JournalEntry.count
        raised = false
        status = begin
          # a body on GET/HEAD/DELETE/OPTIONS goes in rack.input (the test client would put a String into the query)
          if w[:body] && %w[get head delete options].include?(w[:verb])
            process(w[:verb].to_sym, w[:path], headers: w[:headers], env: { "RAW_POST_DATA" => w[:body] })
          else
            process(w[:verb].to_sym, w[:path], params: w[:body], headers: w[:headers])
          end
          response.status
        rescue => e   # unrescued in the test env = an HTTP 500 in production
          raised = true
          crashes << { op: w[:op], error: "#{e.class}: #{e.message[0, 200]}", where: e.backtrace.find { _1.include?("/app/") }, trace: e.backtrace.first(10), ctype: w[:headers]["Content-Type"], path: w[:path][0, 200], body: w[:body].to_s[0, 200] }
          500
        end
        statuses[status] += 1
        body = raised ? "" : response.body
        v, = status == 500 ? [["http_500"]] : FuzzEngine.violations(w, status, response.headers, body)
        v -= ["not_json"] if [413, 414, 431].include?(status)
        v.each { violations[_1] += 1 }
        # a 500 that came back as a RESPONSE (no exception reached the test, e.g. Rails' failsafe) is a crash too
        crashes << { op: w[:op], violations: v, status:, path: w[:path][0, 200], ctype: w[:headers]["Content-Type"], body: w[:body].to_s[0, 200], response: body.to_s[0, 200] } if v.any? && !raised
        money_moved << { op: w[:op], status:, path: w[:path][0, 120] } if status >= 400 && JournalEntry.count != before
        new_lines = cov.take_new
        corpus.observe(op.key, parent, input, FuzzEngine.signature(w, status, body), new_lines.positive?)
        growth << [n + 1, cov.seen.size] if ((n + 1) % 250).zero?
      end
    ensure
      cov.stop!
      Rack::Attack.enabled = true
    end

    report = { seed:, runs:, traced_methods: traced, lines_covered: cov.seen.size, corpus: corpus.entries.values.sum(&:size),
               signatures: corpus.signatures.size, statuses: statuses.sort.to_h, growth:, crashes: crashes.first(10), money_moved: money_moved.first(10) }
    report = JSON.parse(JSON.generate(scrub(report)))
    File.write(ENV["FUZZ_REPORT"], JSON.pretty_generate(report)) if ENV["FUZZ_REPORT"].present?
    puts "\n[w8 fuzz] #{runs} cases, #{traced} traced methods, #{cov.seen.size} lines covered, corpus #{report["corpus"]}, " \
         "#{corpus.signatures.size} signatures, statuses #{statuses.sort.to_h}"

    puts "[w8 fuzz] crashes: #{report['crashes'].to_json[0, 3000]}" if crashes.any?
    assert_empty crashes, "fuzz crashes / property violations (seed #{seed}), see output above"
    assert_empty money_moved, "a refused request wrote a journal entry: #{money_moved.first(5).to_json}"
    assert_operator cov.seen.size, :>, 150, "coverage tracing did not attach"
    assert LedgerVerifier.call(mode: "test").ok
  end
end
