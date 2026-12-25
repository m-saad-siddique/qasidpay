# W8 red-team harness: the attacker's toolkit.
#
# Runs in the `redteam` container (compose profile "redteam"): on the internal + edge
# networks, with NO vault AppRole and NO app secrets. It only knows what an attacker
# would know: URLs, the fixture personas' credentials/tokens (redteam/tmp/fixtures.json,
# made by redteam/fixtures.rb) and whatever the app answers.
#
#   require_relative "../lib/rt"
#   s = RT::Suite.new("money")
#   s.attack("ds-01", category: "double spend", technique: "200 parallel transfers of Rs 100 from Rs 500",
#            expected: "exactly 5 succeed, 195 refused (NSF)") do |ev|
#     res = RT.parallel(200) { |i| api.post_json("/api/v1/transfers", {...}, idem: RT.key) }
#     ev[:statuses] = RT.tally(res.map(&:code))
#     ev[:statuses]["201"] == 5          # truthy = PASS
#   end
#   s.finish!                            # writes /out/W8-redteam-money.{json,txt}
#
# Ground truth (DB) checks live in redteam/checks/<suite>.rb and run inside web after
# the suite (bin/redteam does that); every suite also gets the ledger invariants.
require "net/http"
require "openssl"
require "uri"
require "json"
require "securerandom"
require "time"
require "cgi"
require "socket"

module RT
  BASE = ENV.fetch("RT_BASE", "http://web:3000")          # internal (bypasses Caddy)
  EDGE = ENV.fetch("RT_EDGE", "https://caddy:8443")        # what the internet sees
  OUT  = ENV.fetch("RT_OUT", "/docs/evidence")
  FIXTURES = ENV.fetch("RT_FIXTURES", File.expand_path("../tmp/fixtures.json", __dir__))

  def self.fx = (@fx ||= JSON.parse(File.read(FIXTURES)))
  def self.key(prefix = "rt") = "#{prefix}-#{SecureRandom.hex(12)}"
  def self.tally(xs) = xs.each_with_object(Hash.new(0)) { |x, h| h[x.to_s] += 1 }.sort.to_h
  def self.now_ms = Process.clock_gettime(Process::CLOCK_MONOTONIC, :millisecond)

  # Run n blocks at the same instant (threads + a start barrier), return their results in order.
  # Exceptions are returned as values so one failed request never hides the others.
  def self.parallel(n, &blk)
    gate = Queue.new
    threads = n.times.map do |i|
      Thread.new do
        gate.pop
        begin
          blk.call(i)
        rescue => e
          e
        end
      end
    end
    sleep 0.05
    n.times { gate << :go }
    threads.map(&:value)
  end

  def self.percentile(xs, p)
    return nil if xs.empty?
    s = xs.sort
    s[[(p / 100.0 * s.size).ceil - 1, 0].max]
  end

  Res = Struct.new(:code, :headers, :body, :ms) do
    def json = (@json ||= (JSON.parse(body) rescue {}))
    def status = code.to_i
    def ok? = status.between?(200, 299)
    def location = headers["location"]
    def to_s = "#{code} #{body.to_s[0, 160]}"
  end

  # Minimal HTTP client with a cookie jar, CSRF handling and API helpers.
  # One instance = one "browser" or one API client. Thread-safe for parallel use
  # (a new Net::HTTP connection per request; cookies behind a mutex).
  class Client
    attr_reader :cookies, :csrf
    attr_accessor :token, :headers, :local_host

    def initialize(base: RT::BASE, token: nil, headers: {}, host: nil)
      @base = URI(base)
      @token = token
      @headers = headers
      @host = host || (@base.host == "web" ? "web" : "localhost")
      @cookies = {}
      @mu = Mutex.new
      @csrf = nil
    end

    def request(verb, path, body: nil, headers: {}, json: nil, form: nil, raw_body: nil, follow: false)
      uri = path.start_with?("http") ? URI(path) : URI.join(@base.to_s, path)
      klass = Net::HTTP.const_get(verb.to_s.capitalize)
      req = klass.new(uri)
      req["Host"] = @host
      req["User-Agent"] = headers.delete("User-Agent") || "qasidpay-redteam/1.0"
      req["Accept"] = "application/json, text/html"
      req["Authorization"] = "Bearer #{@token}" if @token
      cookie = @mu.synchronize { @cookies.map { |k, v| "#{k}=#{v}" }.join("; ") }
      req["Cookie"] = cookie unless cookie.empty?
      @headers.merge(headers).each { |k, v| req[k] = v }
      if json
        req["Content-Type"] = "application/json"
        req.body = JSON.generate(json)
      elsif form
        req["Content-Type"] = "application/x-www-form-urlencoded"
        req.body = URI.encode_www_form(form)
      elsif raw_body
        req.body = raw_body
      end
      t0 = RT.now_ms
      # The edge certificate is for "localhost": connect to the caddy container's IP but send
      # SNI/Host "localhost", exactly like a browser on the host does.
      if uri.host == "caddy"
        http = Net::HTTP.new("localhost", uri.port)
        http.ipaddr = (@caddy_ip ||= Addrinfo.getaddrinfo("caddy", nil, :INET).first.ip_address)
      else
        http = Net::HTTP.new(uri.host, uri.port)
      end
      http.local_host = @local_host if @local_host   # W8 bots: bind to one botnet source address
      http.open_timeout = 5
      http.read_timeout = 60
      if uri.scheme == "https"
        http.use_ssl = true
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE   # Caddy's internal CA (sandbox)
      end
      resp = http.start { |h| h.request(req) }
      store_cookies(resp)
      r = Res.new(resp.code, resp.each_header.to_h, resp.body.to_s, RT.now_ms - t0)
      if follow && r.code.start_with?("3") && r.location
        return request(:get, r.location, follow: true)
      end
      r
    end

    def get(path, **o) = request(:get, path, **o)
    def post(path, **o) = request(:post, path, **o)
    def delete(path, **o) = request(:delete, path, **o)
    def patch(path, **o) = request(:patch, path, **o)

    # JSON API: Idempotency-Key + dated version header.
    def api(verb, path, params = nil, idem: nil, headers: {})
      h = { "QasidPay-Version" => "2026-12-19" }.merge(headers)
      h["Idempotency-Key"] = idem if idem
      request(verb, path, form: params, headers: h)
    end

    # Browser form submit: fetch the page, take its CSRF token, POST the form.
    def page(path)
      r = get(path)
      @csrf = r.body[/<meta name="csrf-token" content="([^"]+)"/, 1] || @csrf
      r
    end

    def form_token(html) = html[/name="authenticity_token" value="([^"]+)"/, 1] || @csrf

    def submit(path, fields, from: nil, verb: :post, headers: {})
      src = from ? page(from) : nil
      tok = src ? form_token(src.body) : @csrf
      # W8 bots: behave like a browser running pow_controller.js - solve a proof-of-work the form carries
      fields = RT::PoW.fields(src.body).merge(fields) if src && !fields.key?(:pow_nonce)
      request(verb, path, form: { authenticity_token: tok }.merge(fields), headers: headers)
    end

    def login!(email, password = RT.fx["password"])
      page("/session/new")
      r = submit("/session", { email_address: email, password: password }, from: "/session/new")
      raise "login failed for #{email}: #{r.code} #{r.location}" unless r.code == "302" && !r.location.to_s.include?("/session/new")
      page("/wallet")   # refresh the CSRF token for the signed-in session
      self
    end

    private

    def store_cookies(resp)
      Array(resp.get_fields("set-cookie")).each do |c|
        name, val = c.split(";", 2).first.split("=", 2)
        @mu.synchronize { val.to_s.empty? ? @cookies.delete(name) : @cookies[name] = val }
      end
    end
  end

  # W8 bots: Hashcash-style proof-of-work solver (what a browser's pow_controller.js, or a bot
  # that pays the price, computes). Returns {} when the page asks for none.
  module PoW
    def self.zero_bits(bytes)
      n = 0
      bytes.each_byte { |b| return n + (7 - Math.log2(b).floor) unless b.zero?; n += 8 }
      n
    end

    def self.solve(challenge, bits)
      nonce = 0
      nonce += 1 while zero_bits(OpenSSL::Digest::SHA256.digest("#{challenge}:#{nonce}")) < bits
      nonce.to_s
    end

    def self.fields(html)
      ch = html.to_s[/name="pow_challenge" value="([^"]+)"/, 1] or return {}
      ch = CGI.unescapeHTML(ch)
      bits = html[/data-pow-bits-value="(\d+)"/, 1].to_i
      t0 = RT.now_ms
      nonce = solve(ch, bits)
      (Thread.current[:rt_pow_ms] ||= []) << RT.now_ms - t0
      { pow_challenge: ch, pow_nonce: nonce }
    end
  end

  def self.api_user(token) = Client.new(token: token)
  def self.api_merchant(key) = Client.new(token: key)
  def self.browser(email = nil, base: BASE)
    c = Client.new(base: base)
    email ? c.login!(email) : c
  end

  # Records attacks. Each attack: id, category, technique, expected defence,
  # result (PASS = defence held, FAIL = attack worked, ERROR = harness problem), evidence.
  class Suite
    attr_reader :name, :results

    def initialize(name)
      @name = name
      @results = []
      @started = Time.now.utc
      @mu = Mutex.new
      $stdout.sync = true
      puts "== red team suite #{name} @ #{@started.iso8601} (base #{RT::BASE})"
    end

    # The block gets an evidence hash and returns truthy (defence held) or falsy (broken).
    # Return :skip (with ev[:why]) when the target does not exist (yet).
    def attack(id, category:, technique:, expected:, fix: nil)
      ev = {}
      t0 = RT.now_ms
      verdict = begin
        v = yield(ev)
        v == :skip ? "SKIP" : (v ? "PASS" : "FAIL")
      rescue => e
        ev[:error] = "#{e.class}: #{e.message}"[0, 500]
        ev[:backtrace] = e.backtrace&.first(3)
        "ERROR"
      end
      row = { id:, category:, technique:, expected:, result: verdict, ms: RT.now_ms - t0, evidence: ev }
      row[:fix] = fix if fix
      @mu.synchronize { @results << row }
      puts format("  %-5s %-10s %-22s %s", verdict, id, category[0, 22], technique[0, 90])
      puts "        evidence: #{JSON.generate(ev)[0, 300]}" unless verdict == "PASS"
      row
    end

    def note(text) = (@notes ||= []) << text

    def finish!(extra = {})
      counts = RT.tally(@results.map { |r| r[:result] })
      doc = { suite: @name, started_at: @started.iso8601, finished_at: Time.now.utc.iso8601,
              host_load_before: ENV["RT_LOAD_BEFORE"], base: RT::BASE, counts:, notes: @notes || [],
              results: @results }.merge(extra)
      File.write(File.join(RT::OUT, "W8-redteam-#{@name}.json"), JSON.pretty_generate(doc))
      File.write(File.join(RT::OUT, "W8-redteam-#{@name}.txt"), text(doc))
      puts "== #{@name}: #{counts.map { |k, v| "#{v} #{k}" }.join(', ')}"
      counts.fetch("FAIL", 0) + counts.fetch("ERROR", 0)
    end

    private

    def text(doc)
      out = +"# W8 red team - suite #{doc[:suite]}\n# #{doc[:started_at]} -> #{doc[:finished_at]}  host load before: #{doc[:host_load_before]}\n"
      out << "# result counts: #{doc[:counts]}\n\n"
      doc[:results].each do |r|
        out << "[#{r[:result]}] #{r[:id]} (#{r[:category]}) #{r[:technique]}\n"
        out << "    expected: #{r[:expected]}\n"
        out << "    evidence: #{JSON.generate(r[:evidence])[0, 1500]}\n"
        out << "    fix: #{r[:fix]}\n" if r[:fix]
      end
      doc[:notes].each { |n| out << "note: #{n}\n" }
      out
    end
  end
end
