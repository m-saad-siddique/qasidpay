# W8 appsec: coverage-guided (signature-guided) fuzzer for every /api/v1 operation.
#   bin/redteam fuzz                 (FUZZ_CASES=22000 FUZZ_WORKERS=14 FUZZ_SEED=<int> to change)
# Black box from the attacker's network position (web:3000), with the fuzz personas from
# redteam/checks/fuzz.pre.rb (never funded: the oracle redteam/checks/fuzz.rb proves no
# fuzzed request moved money). Engine: redteam/lib/appsec/fuzz_engine.rb.
require_relative "../lib/rt"
require_relative "../lib/appsec/fuzz_engine"

CASES   = Integer(ARGV[0] || ENV.fetch("FUZZ_CASES", "22000"))   # bin/redteam fuzz 3000
WORKERS = Integer(ENV.fetch("FUZZ_WORKERS", "14"))
SEED    = Integer(ENV.fetch("FUZZ_SEED", Random.new_seed.to_s[0, 9]))
PACE_MS = 45   # per worker = per credential: <= 22 req/s, under the 50/s and 1500/min key limits
pre = JSON.parse(File.read(File.expand_path("../tmp/fuzz.pre.json", __dir__)))
s = RT::Suite.new("fuzz")
s.note("seed #{SEED}, #{CASES} cases, #{WORKERS} workers; personas rt-fuzz* (never funded)")
rng = Random.new(SEED)
H = { "QasidPay-Version" => FuzzEngine::VERSIONS.last }

def send_wire(client, w)
  client.request(w[:verb].to_sym, w[:path], raw_body: w[:body], headers: w[:headers].dup)
end

# ---- seed objects (valid requests) so ids in paths hit real rows of the fuzz shop
m0 = RT.api_merchant(pre["keys"][0])
mk = ->(path, form) { m0.request(:post, "/api/v1#{path}", form:, headers: H.merge("Idempotency-Key" => RT.key("fzseed"))).json }
ids = Hash.new { |h, k| h[k] = [] }
secrets = {}
3.times do |i|
  pi = mk.("/payment_intents", { amount: 1000 + i, description: "fuzz seed", capture_method: i.zero? ? "manual" : "automatic" })
  next unless pi["id"]
  ids["payment_intents"] << pi["id"]
  secrets[pi["id"]] = pi["client_secret"]
end
ids["payment_links"] << mk.("/payment_links", { description: "fuzz link", amount: 1500 })["id"]
ids["plans"] << mk.("/plans", { name: "fuzz plan", amount: 2000 })["id"]
ids["accounts"] << mk.("/accounts", { name: "Fuzz Sub", email: "fuzz-sub@redteam.test" })["id"]
ids["test_clocks"] << m0.request(:post, "/api/v1/test_clocks", form: { name: "fz" }, headers: H).json["id"]
ids["invoices"] << mk.("/invoices", { "lines[][description]" => "x", "lines[][amount]" => 1000, due_date: (Time.now + 86_400 * 9).strftime("%F"),
                                      customer_email: "fuzz-cust@redteam.test" })["id"]
ev = m0.request(:get, "/api/v1/events?limit=5", headers: H).json
ids["events"] += Array(ev["data"]).map { _1["id"] }
ids.each_value(&:compact!)
ctx = { ids:, secrets:, handles: ["@#{pre['peer']['handle']}", "@#{pre['user']['handle']}"], hashes: pre["entry_hashes"] }

doc = JSON.parse(RT::Client.new.request(:get, "/api/v1/openapi.json", headers: H).body)
ops = FuzzEngine.ops_from_openapi(doc)
by_key = ops.to_h { [_1.key, _1] }
corpus = FuzzEngine::Corpus.new(ops, rng)
ops.each { |op| 3.times { corpus.add(FuzzEngine.seed_input(op, ctx, rng)) } }

stats = { cases: 0, statuses: Hash.new(0), per_op: Hash.new(0), violations: Hash.new(0), examples: [], transport: Hash.new(0),
          transport_unrecovered: 0, transport_examples: [], transport_puma_refused: 0,
          no_request_id: 0, puma_level: Hash.new(0), growth: [], five_by_op: Hash.new(0) }
mu = Mutex.new
record = lambda do |w, status, headers, body, input, parent|
  v, info = FuzzEngine.violations(w, status, headers, body)
  # 413/414/431 come from Puma itself (before Rails: request line/headers too big): plain text by design
  # (Puma answers an over-long query string - > 10 KB - with a bare 400 and an empty body)
  puma = [413, 414, 431].include?(status) || (status == 400 && body.to_s.empty? && headers["content-type"].to_s.empty?)
  if puma && v == ["not_json"]
    v = []
    mu.synchronize { stats[:puma_level][status] += 1 }
  end
  sig = FuzzEngine.signature(w, status, body)
  corpus.observe(w[:op], parent, input, sig)
  mu.synchronize do
    stats[:cases] += 1
    stats[:statuses][status] += 1
    stats[:five_by_op][w[:op]] += 1 if status >= 500
    stats[:per_op][w[:op]] += 1
    stats[:no_request_id] += 1 if info[:no_request_id]
    v.each { |x| stats[:violations][x] += 1 }
    if v.any? && stats[:examples].size < 60
      stats[:examples] << { violations: v, op: w[:op], verb: w[:verb], path: w[:path][0, 300], body: w[:body].to_s.dup.force_encoding("UTF-8").scrub[0, 300],
                            headers: w[:headers].reject { |k, _| k == "Authorization" }.transform_values { _1.to_s.dup.force_encoding("UTF-8").scrub[0, 80] },
                            status:, response: body.to_s.dup.force_encoding("UTF-8").scrub[0, 300], mutations: input[:mutations] }
    end
    stats[:growth] << [stats[:cases], corpus.signatures.size] if (stats[:cases] % 1000).zero?
  end
end

t0 = RT.now_ms
# ---- sign-in endpoint: few cases, sequential (per-IP login limit is 20/min)
tok_op = by_key.fetch("POST /auth/token")
12.times do
  input = FuzzEngine.mutate(FuzzEngine.seed_input(tok_op, ctx, rng), by_key, ctx, rng)
  input[:op] = tok_op.key
  w = FuzzEngine.wire(input, by_key, { merchant: pre["keys"][0], user: pre["tokens"][0] })
  r = send_wire(RT::Client.new, w)
  record.(w, r.status, r.headers, r.body, input, nil)
rescue => e
  stats[:transport][e.class.name] += 1
end

# ---- the main loop: WORKERS threads, each with its own credential pair
budget = Queue.new
(CASES - stats[:cases]).times { budget << 1 }
threads = WORKERS.times.map do |wi|
  Thread.new do
    trng = Random.new(SEED + wi + 1)
    client = RT::Client.new
    tokens = { merchant: pre["keys"][wi % pre["keys"].size], user: pre["tokens"][wi % pre["tokens"].size] }
    loop do
      begin
        budget.pop(true)
      rescue ThreadError
        break
      end
      op = corpus.pick_op
      parent = corpus.pick_parent(op.key)
      input = parent && trng.rand < 0.92 ? FuzzEngine.mutate(parent.input, by_key, ctx, trng) : FuzzEngine.seed_input(op, ctx, trng)
      input[:op] = op.key
      w = FuzzEngine.wire(input, by_key, tokens.merge(other_kind: nil))
      w[:headers]["Authorization"] = "Bearer #{pre['live_key']}" if input[:auth] == :other_kind && op.auth == :merchant && trng.rand < 0.5
      started = RT.now_ms
      begin
        r = send_wire(client, w)
        record.(w, r.status, r.headers, r.body, input, parent)
      rescue => e
        # A reset is either a dying worker (bad) or the network/Puma dropping one connection under
        # load (host load ~35 during these runs). Send the SAME request once more on a fresh
        # connection: answered (and not 5xx) = transient transport, kept as evidence; a second
        # failure or a 5xx counts against fz-05 as before.
        # (up to 3 tries, 1 s / 3 s / 6 s apart: Docker's embedded DNS + the loaded host have shown
        # multi-second stalls - Net::OpenTimeout includes the name lookup of "web")
        retry_status = nil
        [1, 3, 6].each do |pause|
          sleep pause
          retry_status = begin
            send_wire(RT::Client.new, w).status
          rescue => e2
            e2.class.name
          end
          break if retry_status.is_a?(Integer)
        end
        mu.synchronize do
          stats[:cases] += 1
          stats[:transport][e.class.name] += 1
          # Puma refuses a query string > 10 KB (request line > 12 KB) in its HTTP parser and closes
          # the socket while the client is still writing the line: the client sees RST or a bare 400
          # (web log "HTTP element QUERY_STRING is longer than the (1024 * 10) allowed length").
          # That is the documented Puma-level refusal (fz-03 puma_level_plain), not a crash.
          query = w[:path].to_s.split("?", 2)[1].to_s
          if e.is_a?(Errno::ECONNRESET) && (query.bytesize > 10 * 1024 || w[:path].to_s.bytesize > 12 * 1024)
            stats[:transport_puma_refused] += 1
            next
          end
          bad = !retry_status.is_a?(Integer) || retry_status >= 500
          stats[:transport_unrecovered] += 1 if bad
          if stats[:transport_examples].size < 15
            stats[:transport_examples] << { op: w[:op], verb: w[:verb], body_bytes: w[:body].to_s.bytesize,
                                            header_bytes: w[:headers].sum { |k, v| k.size + v.to_s.bytesize }, path_bytes: w[:path].bytesize,
                                            mutations: input[:mutations], error: e.class.name, retry: retry_status, at_s: ((RT.now_ms - t0) / 1000.0).round(1) }
          end
        end
      end
      wait = PACE_MS - (RT.now_ms - started)
      sleep(wait / 1000.0) if wait.positive?
    end
  end
end
threads.each(&:join)
elapsed = (RT.now_ms - t0) / 1000.0
stats[:growth] << [stats[:cases], corpus.signatures.size]
puts "  fuzz: #{stats[:cases]} cases in #{elapsed.round(1)} s, #{corpus.signatures.size} signatures, statuses #{stats[:statuses].sort.to_h}"

s.attack("fz-01", category: "fuzz robustness", technique: "#{stats[:cases]} mutated requests over #{ops.size} API operations (types, sizes, unicode, nesting, boundary numbers, encodings, headers, auth, ids)",
         expected: "no HTTP 5xx", fix: "ApiParamGuard (scalar-only params + documented nesting, timestamp bounds, RangeError -> 400) included in Api::V1::BaseController") do |ev|
  ev[:statuses] = stats[:statuses].sort.to_h
  ev[:five_xx_by_op] = stats[:five_by_op].reject { |k, _| k.include?(" /mobile") }
  ev[:five_xx_by_op].empty?
end
s.attack("fz-06", category: "fuzz robustness (W12)", technique: "the same mutations against the W12 mobile API (/api/v1/mobile/*, in ApiSpec::OPS)",
         expected: "no HTTP 5xx (W12 owns these controllers: findings are reported to W12, not fixed here)") do |ev|
  ev[:cases] = stats[:per_op].select { |k, _| k.include?(" /mobile") }.values.sum
  ev[:five_xx_by_op] = stats[:five_by_op].select { |k, _| k.include?(" /mobile") }
  ev[:examples] = stats[:examples].select { _1[:op].include?(" /mobile") && _1[:status] >= 500 }.first(3).map { _1.slice(:op, :body, :status) }
  ev[:cases].zero? ? :skip : ev[:five_xx_by_op].empty?
end
s.attack("fz-02", category: "fuzz info leak", technique: "every response body scanned for stack traces, SQL, Ruby/Rails class names, file paths",
         expected: "none (unless echoing the attacker's own text)") do |ev|
  ev[:leaks] = stats[:violations].select { |k, _| k.start_with?("leak:") }
  ev[:leaks].empty?
end
s.attack("fz-03", category: "fuzz error shape", technique: "every 4xx body parsed",
         expected: "JSON {error:{type,message}} (request_id in body or X-Request-Id)",
         fix: "W8::ApiErrorsApp (config/initializers/w8_api_errors.rb): unparseable JSON/query, unknown /api routes and crashes use the API error shape") do |ev|
  ev[:bad_shape] = stats[:violations].slice("error_shape", "not_json")
  ev[:no_request_id_in_body] = stats[:no_request_id]
  ev[:puma_level_plain] = stats[:puma_level]
  ev[:bad_shape].values.sum.zero?
end
s.attack("fz-04", category: "fuzz coverage", technique: "signature-guided corpus (route, status, error type/code, message class)",
         expected: "corpus keeps finding new behaviour, then plateaus") do |ev|
  ev[:unique_signatures] = corpus.signatures.size
  ev[:corpus_size] = corpus.entries.values.sum(&:size)
  ev[:growth] = stats[:growth].each_slice([stats[:growth].size / 8, 1].max).map(&:first) + [stats[:growth].last]
  ev[:rate_per_s] = (stats[:cases] / elapsed).round(1)
  corpus.signatures.size > ops.size
end
s.attack("fz-05", category: "fuzz harness", technique: "transport errors + throttled answers",
         expected: "no reset that a retry on a fresh connection does not answer (a crashed Puma worker would show here), resets < 0.5 %; 429s rare") do |ev|
  ev[:transport] = stats[:transport]
  ev[:transport_puma_refused] = stats[:transport_puma_refused]   # resets on over-long request lines (Puma parser)
  ev[:transport_unrecovered] = stats[:transport_unrecovered]
  ev[:transport_examples] = stats[:transport_examples]
  ev[:throttled] = stats[:statuses][429]
  # a crashed worker resets every request it holds AND the retry would hit the restart; a
  # transient drop is answered on retry. Passing needs: no unrecovered reset, resets < 0.5 %.
  stats[:transport_unrecovered].zero? && (stats[:transport].values.sum - stats[:transport_puma_refused]) <= [3, stats[:cases] / 200].max
end

File.write(File.join(RT::OUT, "W8-redteam-fuzz-corpus.json"), JSON.pretty_generate(
  seed: SEED, cases: stats[:cases], elapsed_s: elapsed, per_op: stats[:per_op].sort.to_h,
  signatures: corpus.signatures.sort_by { -_2 }.to_h, violation_examples: stats[:examples]))
exit(s.finish!(fuzz: { seed: SEED, cases: stats[:cases], elapsed_s: elapsed, unique_signatures: corpus.signatures.size,
                       violations: stats[:violations], examples: stats[:examples].first(20) }) > 0 ? 1 : 0)
