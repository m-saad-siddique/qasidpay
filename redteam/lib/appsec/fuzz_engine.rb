# W8 appsec: coverage-guided fuzzer for the JSON API (/api/v1).
#
# Pure Ruby (no Rails, no gems) so the SAME engine runs in two places:
#   * the attacker box   - redteam/suites/fuzz.rb, black box over HTTP against web:3000.
#     "Coverage" = the response SIGNATURE (route, status, error type/code, message class):
#     an input that produced a signature nobody produced before joins the corpus.
#   * the ci container   - test/integration/w8_appsec_fuzz_test.rb, in-process, where
#     "coverage" is real Ruby line coverage of app/ (TracePoint on every method of the
#     API controllers + the services they call): an input that ran a new line joins the corpus.
#
# Loop (AFL-style, simplified): pick an operation (more energy for ops that recently found
# something new), pick a parent input from its corpus (favouring productive parents),
# stack 1-4 mutations (types, sizes, unicode, nesting, boundary numbers, encodings,
# headers, auth, ids), send, check the properties, keep the input if it was "new".
#
# Properties checked on EVERY response (FuzzEngine.violations):
#   no 5xx · no stack trace / SQL / Ruby class names in the body (unless the attacker put
#   that very text in the request) · every 4xx is JSON {error:{type,message}} · 2xx is JSON.
require "json"
require "securerandom"
require "uri"

module FuzzEngine
  VERSIONS = %w[2026-12-18 2026-12-19].freeze

  Op = Struct.new(:verb, :path, :idem, :body, :list, :auth, :weight, keyword_init: true) do
    def key = "#{verb.upcase} #{path}"
    def ids? = path.include?("{id}") || path.include?("{entry_hash}")
    def resource = path.split("/")[1]
  end

  # Operations from the OpenAPI document (merchant API) + the wallet-user endpoints that
  # are not in the merchant spec.
  def self.ops_from_openapi(doc)
    ops = []
    doc.fetch("paths").each do |path, verbs|
      verbs.each do |verb, op|
        props = op.dig("requestBody", "content", "application/x-www-form-urlencoded", "schema", "properties") || {}
        idem = op["parameters"].to_a.any? { _1["$ref"].to_s.end_with?("IdempotencyKey") }
        list = op.dig("responses", "200", "content", "application/json", "schema", "$ref").to_s.end_with?("/List")
        ops << Op.new(verb:, path:, idem:, body: props, list:, auth: :merchant, weight: 1.0)
      end
    end
    ops + EXTRA_OPS
  end

  S = { "type" => "string" }.freeze
  M = { "type" => "integer", "minimum" => 0 }.freeze
  EXTRA_OPS = [
    Op.new(verb: "get", path: "/balance", idem: false, body: { "mode" => { "enum" => %w[test live] } }, list: false, auth: :user, weight: 1.0),
    Op.new(verb: "get", path: "/balance", idem: false, body: {}, list: false, auth: :merchant, weight: 0.5),
    Op.new(verb: "post", path: "/transfers", idem: true, body: { "to" => S, "amount" => M, "note" => S, "mode" => { "enum" => %w[test] }, "otp" => S },
           list: false, auth: :user, weight: 2.0),
    Op.new(verb: "post", path: "/payment_intents/{id}/confirm", idem: true, body: { "client_secret" => S }, list: false, auth: :user, weight: 1.5),
    Op.new(verb: "get", path: "/ledger/receipts/{entry_hash}", idem: false, body: {}, list: false, auth: :none, weight: 0.5),
    Op.new(verb: "get", path: "/openapi.json", idem: false, body: {}, list: false, auth: :none, weight: 0.2),
    # sign-in is rate limited per IP + per email (Rack::Attack): the driver caps these cases.
    Op.new(verb: "post", path: "/auth/token", idem: false, body: { "email" => S, "password" => S, "otp" => S }, list: false, auth: :none, weight: 0.0)
  ].freeze

  # ---------------------------------------------------------------- value pools
  INTS = [0, 1, -1, 99, 100, 101, 5_000, 100_000_000, 100_000_001, 2**31 - 1, 2**31, 2**32, 2**53 + 1,
          2**63 - 1, 2**63, 2**64, -(2**63), -(2**63) - 1, 10**30, 10**400].freeze
  NUMERIC_STRINGS = ["1e3", "1.5", "100.00", "0x64", "0b11", "0o17", "017", "1_000", "+100", " 100 ", "100\n", "-0",
                     "\u0661\u0660\u0660", "\uFF11\uFF10\uFF10", "NaN", "Infinity", "-Infinity", "1e400", "9" * 400,
                     "00000000100", "100abc", "", " ", "1,000", "١٢٣"].freeze
  STRINGS = ["", " ", "a", "a" * 256, "a" * 10_000, "\u0000", "a\u0000b", "%00", "\r\n", "\t", "<script>alert(1)</script>",
             "\"><img src=x onerror=alert(1)>", "' OR '1'='1", "1; DROP TABLE users", "%", "_", "%_%", "\\", "../../../etc/passwd",
             "\u{1F600}" * 50, "\u202Egnp.exe", "\u200B\u200C\u200D", "e\u0301\u0301\u0301", "\u{1D54F}", "\uFEFFbom", "${jndi:ldap://x/a}",
             "{{7*7}}", "%s%s%s%n", "null", "true", "false", "[]", "{}", "undefined", "NaN", "@", "@@", "@red", "=cmd|' /C calc'!A0",
             "pi_", "pi_#{'A' * 40}", "plink_AAAAAAAA", "sk_test_#{'A' * 32}", "admin@qasidpay.test", "rt-victim@redteam.test",
             "x" * 70_000].freeze
  BOOLS = [true, false, "true", "false", "1", "0", "yes", "TRUE", "", nil, "null"].freeze
  DATES = ["2027-01-15", "2026-02-30", "9999-12-31", "0000-00-00", "-1", "2026-13-01", "yesterday", "1e10", "2027-01-15T25:61:00Z",
           "20270115", "2027/01/15", "\u0662\u0660\u0662\u0667-01-01", "99999-01-01", "1970-01-01"].freeze
  TIMES = [0, -1, 1, 1_766_000_000, 4_102_444_800, 4_102_444_801, 2**31, 2**40, 10**20, "abc", "1e9", "1766000000.5", " 1766000000"].freeze
  WEIRD_KEYS = ["amount[]", "amount[$ne]", "id", "id[]", "__proto__", "constructor[prototype]", "merchant_id", "user_id", "livemode",
                "mode", "status", "fee_bps", "balance_minor", "role", "a" * 300, "\u{1F600}", "expand[]", "metadata[x][y]",
                "controller", "action", "format", "_method", "authenticity_token", "limit", "starting_after", "ending_before"].freeze
  ID_MUTANTS = ["0", "-1", "1", "999999999999999999999", "pi_#{'A' * 24}", "plink_ZZZZZZZZZZZZ", "acct_x", "%00", "..%2F..%2Fetc",
                "%2e%2e", "a%2Fb", "%F0%9F%98%80", "%FF", "x" * 2000, "null", "undefined", "%27%20OR%201%3D1", "*", "%25", "_", "1.json",
                "1.xml", "%0d%0aSet-Cookie:x=1"].freeze
  CTYPES = ["application/json", "application/x-www-form-urlencoded", "text/plain", "application/xml", "multipart/form-data; boundary=x",
            "application/json; charset=utf-16", "application/vnd.api+json", "", "*/*", "application/json, text/html"].freeze
  RAW_BODIES = ['{"amount":', '{"amount": 1e999}', '{"amount": 100, "amount": "x"}', "[1,2,3]", '"str"', "123", "null", "true",
                "#{'[' * 600}#{']' * 600}", "{\"a\":#{'{"a":' * 200}1#{'}' * 200}}", "\xEF\xBB\xBF{\"amount\":100}", "\xFF\xFE\x00x",
                "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><x>&e;</x>",
                "amount=100&amount[]=1", "a=%ZZ", "a=#{'%' * 5}", "--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--x--",
                "{\"description\": \"\\ud800\"}", "{\"amount\": -0}", "{\"metadata\": {\"k\": {\"deep\": 1}}}", ""].freeze
  IDEM_KEYS = [nil, "", "short", "a" * 101, "a" * 5000, "key with spaces", "\u{1F600}" * 4, "../../x", "ok-key-%%%", "0" * 8].freeze
  VERSION_MUTANTS = [nil, "", "2026-12-17", "2099-01-01", "latest", "2026-12-19 ", "2026-12-19,2026-12-18", "x" * 300, "\u{1F600}"].freeze

  # ---------------------------------------------------------------- generation
  # ctx: { ids: {"payment_intents"=>[..], ...}, secrets: {pi_id=>client_secret}, handles: [..], emails: [..], hashes: [..] }
  def self.valid_value(name, schema, ctx, rng)
    s = schema || {}
    return s["enum"].sample(random: rng) if s["enum"]
    case name.to_s
    when /amount\]?\z/, "amount_to_capture" then rng.rand(100..5_000)
    when "application_fee_amount" then 0
    when "to" then ctx[:handles].to_a.sample(random: rng) || "@nobody"
    when /email/ then "fuzz+#{rng.rand(1000)}@redteam.test"
    when "destination", /transfer_data/ then ctx.dig(:ids, "accounts").to_a.sample(random: rng) || "acct_none"
    when "client_secret" then ctx[:secrets].to_a.sample(random: rng)&.last.to_s
    when "settlement_iban" then "PK36SCBL0000001123456702"
    when "mcc" then "5999"
    when "due_date" then "2027-01-15"
    when "customer" then ctx[:handles].to_a.first.to_s
    when "frozen_time", "expires_at" then 1_800_000_000 + rng.rand(10_000_000)
    when "interval_count" then 1
    when "trial_period_days" then 0
    when "max_uses" then 5
    when "password" then "not-the-password"
    when "otp" then "000000"
    when "active", "submit", "at_period_end" then "false"
    else
      case s["type"]
      when "integer" then rng.rand(1..1000)
      when "boolean" then [true, false].sample(random: rng)
      else "fuzz #{name} #{rng.rand(10_000)}"
      end
    end
  end

  # "transfer_data[destination]" -> ["transfer_data", "destination"]; "lines[][amount]" -> ["lines", :list, "amount"]
  def self.split_key(name)
    head, rest = name.to_s.split("[", 2)
    return [head] unless rest
    [head] + rest.scan(/\[?([^\[\]]*)\]/).flatten.map { _1.empty? ? :list : _1 }
  end

  def self.assign(h, parts, v)
    k, *rest = parts
    return h[k] = v if rest.empty?
    if rest.first == :list
      h[k] ||= [{}]
      return h[k][0] = v if rest.size == 1
      return assign(h[k][0], rest[1..], v)
    end
    h[k] ||= {}
    assign(h[k], rest, v)
  end

  def self.seed_input(op, ctx, rng)
    params = {}
    op.body.each { |name, sch| assign(params, split_key(name), valid_value(name, sch, ctx, rng)) }
    if op.list && rng.rand < 0.5
      params["limit"] = rng.rand(1..100)
      params["expand"] = ["payment_intent"] if rng.rand < 0.3
    end
    params["mode"] = "test" if op.path == "/transfers"
    { op: op.key, verb: op.verb, id: pick_id(op, ctx, rng), params:, enc: op.verb == "get" ? "query" : (rng.rand < 0.5 ? "form" : "json"),
      raw: nil, ctype: nil, idem: op.idem ? :fresh : nil, version: :ok, auth: :ok, extra_headers: {} }
  end

  def self.pick_id(op, ctx, rng)
    return nil unless op.ids?
    return ctx[:hashes].to_a.sample(random: rng) || ("ab" * 32) if op.path.include?("{entry_hash}")
    ctx.dig(:ids, op.resource).to_a.sample(random: rng) || "#{op.resource[0, 3]}_#{SecureRandom.alphanumeric(14)}"
  end

  # ---------------------------------------------------------------- mutation
  def self.leaves(h, prefix = [], out = [])
    case h
    when Hash then h.each { |k, v| leaves(v, prefix + [k], out) }
    when Array then h.each_with_index { |v, i| leaves(v, prefix + [i], out) }
    else out << prefix
    end
    out
  end

  def self.set_in(h, path, v)
    return v if path.empty?
    cur = h
    path[0..-2].each { |k| cur = cur[k] }
    cur[path.last] = v
    h
  end

  def self.interesting(rng, key = nil)
    case key.to_s
    when /amount|limit|count|days|max_uses/ then rng.rand < 0.6 ? INTS.sample(random: rng) : NUMERIC_STRINGS.sample(random: rng)
    when /time|expires|created_gte/ then TIMES.sample(random: rng)
    when /date/ then DATES.sample(random: rng)
    when /active|submit|period_end|livemode/ then BOOLS.sample(random: rng)
    else
      case rng.rand(10)
      when 0..4 then STRINGS.sample(random: rng)
      when 5..6 then INTS.sample(random: rng)
      when 7 then NUMERIC_STRINGS.sample(random: rng)
      when 8 then BOOLS.sample(random: rng)
      else [1.5, -0.0, 1e308, 100.0].sample(random: rng)
      end
    end
  end

  def self.nest(v, rng)
    case rng.rand(6)
    when 0 then [v]
    when 1 then { "x" => v }
    when 2 then { "$ne" => v }
    when 3 then [v, v, { "a" => [v] }]
    when 4 then (1..rng.rand(2..40)).reduce(v) { |acc, _| rng.rand < 0.5 ? [acc] : { "a" => acc } }
    else {}
    end
  end

  MUTATORS = %i[value value value type_confuse add_param drop_param encoding raw_body idem version ctype auth id verb
                big_list unicode_key duplicate_idem].freeze

  def self.mutate(input, ops_by_key, ctx, rng, stack: nil)
    m = Marshal.load(Marshal.dump(input))
    (stack || rng.rand(1..4)).times do
      mut = MUTATORS.sample(random: rng)
      m[:mutations] = (m[:mutations] || []).last(6) + [mut]
      case mut
      when :value
        ls = leaves(m[:params])
        if ls.empty? then m[:params][WEIRD_KEYS.sample(random: rng)] = interesting(rng)
        else
          path = ls.sample(random: rng)
          m[:params] = set_in(m[:params], path, interesting(rng, path.last))
        end
      when :type_confuse
        ls = leaves(m[:params])
        next if ls.empty?
        path = ls.sample(random: rng)
        cur = path.reduce(m[:params]) { |acc, k| acc[k] }
        m[:params] = set_in(m[:params], path, nest(cur, rng))
      when :add_param
        k = rng.rand < 0.5 ? WEIRD_KEYS.sample(random: rng) : ops_by_key.values.flat_map { _1.body.keys }.sample(random: rng).to_s.split("[").first
        m[:params][k] = rng.rand < 0.7 ? interesting(rng, k) : nest(interesting(rng, k), rng)
      when :drop_param
        k = m[:params].keys.sample(random: rng)
        m[:params].delete(k) if k
      when :encoding
        m[:enc] = %w[form json query].sample(random: rng)
      when :raw_body
        m[:raw] = RAW_BODIES.sample(random: rng)
        m[:ctype] = rng.rand < 0.7 ? "application/json" : CTYPES.sample(random: rng)
      when :idem
        m[:idem] = rng.rand < 0.2 ? :fresh : IDEM_KEYS.sample(random: rng)
      when :duplicate_idem
        m[:idem] = "fuzz-reused-key-#{rng.rand(4)}"   # same key, different bodies -> 422 (never a replay of another body)
      when :version
        m[:version] = VERSION_MUTANTS.sample(random: rng)
      when :ctype
        m[:ctype] = CTYPES.sample(random: rng)
      when :auth
        m[:auth] = %i[none garbage other_kind live_format basic empty_bearer lowercase].sample(random: rng)
      when :id
        m[:id] = rng.rand < 0.25 ? ctx[:ids].values.flatten.sample(random: rng) : ID_MUTANTS.sample(random: rng)
        m[:id_raw] = true
      when :verb
        m[:verb] = %w[get post patch put delete head options].sample(random: rng)
      when :big_list
        m[:params]["lines"] = Array.new(rng.rand(1..60)) { { "description" => interesting(rng), "amount" => interesting(rng, "amount") } }
      when :unicode_key
        m[:params]["k\u0000ey"] = "v"
      end
    end
    m
  end

  # ---------------------------------------------------------------- wire encoding
  def self.esc(s) = URI.encode_www_form_component(s.to_s)

  def self.form_pairs(v, prefix, out)
    case v
    when Hash then v.each { |k, x| form_pairs(x, prefix ? "#{prefix}[#{k}]" : k.to_s, out) }
    when Array then v.each { |x| form_pairs(x, "#{prefix}[]", out) }
    when nil then out << esc(prefix)
    else out << "#{esc(prefix)}=#{esc(v)}"
    end
    out
  end

  def self.form(params) = form_pairs(params, nil, []).join("&")

  def self.json(params)
    JSON.generate(params)
  rescue JSON::GeneratorError, Encoding::UndefinedConversionError, FloatDomainError
    JSON.generate(params.to_s)
  end

  # -> { verb:, path:, body:, headers: {} } ; tokens: { merchant:, user:, other_kind:, live_format: }
  def self.wire(input, ops_by_key, tokens)
    op = ops_by_key.fetch(input[:op])
    path = "/api/v1" + op.path
    if op.ids?
      idv = input[:id].to_s
      idv = esc(idv) unless input[:id_raw]
      path = path.sub(/\{(id|entry_hash)\}/, idv)
    end
    verb = input[:verb]
    body = nil
    headers = {}
    if input[:raw]
      body = input[:raw].dup.force_encoding("BINARY")
    elsif input[:enc] == "query" || %w[get head delete options].include?(verb)
      q = form(input[:params])
      path += (path.include?("?") ? "&" : "?") + q unless q.empty?
    elsif input[:enc] == "json"
      body = json(input[:params])
      headers["Content-Type"] = "application/json"
    else
      body = form(input[:params])
      headers["Content-Type"] = "application/x-www-form-urlencoded"
    end
    headers["Content-Type"] = input[:ctype] if input[:ctype]
    headers.delete("Content-Type") if headers["Content-Type"] == ""
    v = input[:version] == :ok ? VERSIONS.last : input[:version]
    headers["QasidPay-Version"] = v.to_s.dup.force_encoding("BINARY") unless v.nil?
    case input[:idem]
    when :fresh then headers["Idempotency-Key"] = "fz-#{SecureRandom.hex(12)}"
    when nil then nil
    else headers["Idempotency-Key"] = input[:idem].to_s.dup.force_encoding("BINARY")
    end
    want = op.auth
    tok = case input[:auth]
          when :ok then want == :none ? nil : tokens[want]
          when :none then nil
          when :garbage then "garbage-#{SecureRandom.hex(10)}"
          when :other_kind then want == :user ? tokens[:merchant] : tokens[:user]
          when :live_format then "sk_live_#{SecureRandom.alphanumeric(32)}"
          when :empty_bearer then ""
          when :lowercase then "__lower__"
          when :basic then "__basic__"
          end
    case tok
    when nil then nil
    when "__basic__" then headers["Authorization"] = "Basic #{['a:b'].pack('m0')}"
    when "__lower__" then headers["Authorization"] = "bearer #{tokens[want == :none ? :merchant : want]}"
    else headers["Authorization"] = "Bearer #{tok}"
    end
    headers.merge!(input[:extra_headers] || {})
    { verb:, path:, body:, headers:, op: op.key }
  end

  # ---------------------------------------------------------------- properties
  LEAK = /(ActiveRecord::|ActionController::|ActiveModel::|ActionDispatch::|ActiveSupport::|PG::|Zeitwerk|NoMethodError|NameError|
          TypeError|undefined\ method|undefined\ local|stack\ level\ too\ deep|\.rb:\d+|\/usr\/local\/bundle|\/rails\/(app|lib|config)\/|
          backtrace|SELECT\s.{0,80}\sFROM\s|INSERT\ INTO|UPDATE\s\w+\sSET|syntax\ error\ at|\#<[A-Z][A-Za-z:]+[\s>])/x

  # -> [violations], info
  def self.violations(w, status, headers, body)
    v = []
    v << "http_#{status}" if status >= 500
    text = body.to_s.dup.force_encoding("UTF-8").scrub
    req_text = "#{w[:path]} #{w[:body]} #{w[:headers]}".dup.force_encoding("UTF-8").scrub
    if (m = text.match(LEAK)) && !req_text.include?(m[0])
      v << "leak:#{m[0][0, 40]}"
    end
    ctype = (headers["content-type"] || headers["Content-Type"]).to_s
    return [v, {}] if [204, 304].include?(status) || w[:verb] == "head"
    j = begin
      JSON.parse(text)
    rescue JSON::ParserError
      nil
    end
    v << "not_json" unless j && ctype.include?("json")
    info = {}
    if status >= 400 && j
      e = j.is_a?(Hash) && j["error"]
      unless e.is_a?(Hash) && e["type"].is_a?(String) && e["message"].is_a?(String)
        v << "error_shape"
      end
      info[:no_request_id] = true if e.is_a?(Hash) && !e["request_id"]
    end
    [v, info]
  end

  def self.signature(w, status, body)
    j = (JSON.parse(body.to_s) rescue nil)
    e = j.is_a?(Hash) && j["error"].is_a?(Hash) ? j["error"] : {}
    msg = e["message"].to_s.gsub(/"[^"]*"|'[^']*'/, "Q").gsub(/\d+/, "N").gsub(/\b(pi|plink|plan|acct|inv|sub|po|evt|re|dp|tc|tr)_\w+/, "ID")[0, 70]
    obj = j.is_a?(Hash) && !j["error"] ? "obj:#{j['object']}" : nil
    [w[:verb], w[:op], status, e["type"], e["code"], msg, obj].join("|")
  end

  # ---------------------------------------------------------------- corpus + scheduling
  class Corpus
    Entry = Struct.new(:input, :finds, :picks)
    attr_reader :entries, :signatures, :op_energy

    def initialize(ops, rng)
      @ops = ops
      @rng = rng
      @entries = Hash.new { |h, k| h[k] = [] }
      @signatures = {}
      @op_energy = ops.to_h { [_1.key, 1.0] }
      @mu = Mutex.new
    end

    def add(input) = @mu.synchronize { @entries[input[:op]] << Entry.new(input, 1, 0) }

    def pick_op
      @mu.synchronize do
        weighted = @ops.select { _1.weight.positive? }.map { [_1, _1.weight * @op_energy[_1.key]] }
        total = weighted.sum(&:last)
        r = @rng.rand * total
        weighted.each { |op, w| return op if (r -= w) <= 0 }
        weighted.last.first
      end
    end

    def pick_parent(op_key)
      @mu.synchronize do
        list = @entries[op_key]
        return nil if list.empty?
        # favour parents that found new things and have not been mutated much yet
        best = list.max_by(3) { |e| (e.finds + @rng.rand) / Math.sqrt(e.picks + 1) }
        e = @rng.rand < 0.75 ? best.sample(random: @rng) : list.sample(random: @rng)
        e.picks += 1
        e
      end
    end

    # record a result; returns true when it was new (and the input joined the corpus)
    def observe(op_key, parent, input, sig, extra_new = false)
      @mu.synchronize do
        fresh = !@signatures.key?(sig)
        @signatures[sig] = (@signatures[sig] || 0) + 1
        @op_energy[op_key] = [@op_energy[op_key] * 0.995, 0.3].max
        if fresh || extra_new
          @entries[op_key] << Entry.new(input, 1, 0) if @entries[op_key].size < 400
          parent.finds += 1 if parent
          @op_energy[op_key] = [@op_energy[op_key] + 0.5, 6.0].min
        end
        fresh || extra_new
      end
    end
  end
end
