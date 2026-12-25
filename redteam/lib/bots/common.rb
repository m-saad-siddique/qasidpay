# W8 bots: shared kit for the simulated attackers (redteam/suites/bots.rb).
#
#   Bots::Tracker   every attacker / benign action with its outcome and a timestamp ->
#                   detection rate, time-to-detect, false-positive rate
#   Bots::Human     think time with jitter, typing cadence, realistic browser identities
#   Bots::Net       rotating client IPs (X-Forwarded-For on the internal path = a botnet /
#                   residential-proxy pool; the edge ignores spoofed XFF, checked in bt-xff)
#   Bots::Web       form helpers on top of RT::Client (CSRF meta token, hidden fields, PoW)
#   Bots::SocFeed   polls /ops/alerts.json as the ops persona: when did the SOC SEE it?
require_relative "../rt"

module Bots
  SPEED = Float(ENV.fetch("RT_BOTS_SPEED", "0.25"))   # 1.0 = real human pace; the suite compresses time

  OUTCOMES = %w[blocked step_up challenged flagged passed error].freeze

  class Tracker
    Action = Struct.new(:who, :kind, :action, :outcome, :code, :at_ms, :detail, keyword_init: true)
    attr_reader :actions

    def initialize = (@actions = []; @mu = Mutex.new; @t0 = Time.now.to_f)

    def record(who, action, outcome, code: nil, kind: :attacker, detail: nil)
      a = Action.new(who:, kind:, action:, outcome: outcome.to_s, code: code.to_s, at_ms: (Time.now.to_f * 1000).round, detail:)
      @mu.synchronize { @actions << a }
      a
    end

    def for(who) = @actions.select { _1.who == who }

    # blocked + step_up (no 2FA to give) + flagged = detected; challenged = paid a PoW but got through
    def first_ms(who) = self.for(who).map(&:at_ms).min

    def summary(who, soc_first_ms: nil)
      xs = self.for(who)
      return nil if xs.empty?
      t = RT.tally(xs.map(&:outcome))
      first = xs.map(&:at_ms).min
      first_def = xs.select { %w[blocked step_up flagged challenged].include?(_1.outcome) }.map(&:at_ms).min
      stopped = t.fetch("blocked", 0) + t.fetch("step_up", 0)
      { actions: xs.size, outcomes: t,
        blocked_pct: pct(stopped, xs.size), detected_pct: pct(stopped + t.fetch("flagged", 0) + t.fetch("challenged", 0), xs.size),
        passed_undetected: t.fetch("passed", 0),
        time_to_first_defence_s: first_def && ((first_def - first) / 1000.0).round(1),
        time_to_soc_alert_s: soc_first_ms && ((soc_first_ms - first) / 1000.0).round(1) }
    end

    def pct(n, d) = d.zero? ? 0.0 : (100.0 * n / d).round(1)
  end

  module Human
    module_function

    BROWSERS = [
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
      "Mozilla/5.0 (Linux; Android 14; SM-A546E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
      "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"
    ].freeze

    def ua = BROWSERS.sample

    # log-normal-ish think time (people: mostly short, sometimes long)
    def think(min_s, max_s)
      s = min_s + (max_s - min_s) * (rand**1.7)
      sleep(s * SPEED)
      s
    end

    # What behaviour_controller.js would post for a person typing `chars` characters.
    def typing_hint(chars, read_ms: rand(2_500..9_000))
      gaps = Array.new([chars - 1, 0].max) { (110 + rand * 180 + (rand < 0.1 ? rand(400) : 0)).round }
      mean = gaps.empty? ? 0 : gaps.sum / gaps.size
      sd = gaps.empty? ? 0 : Math.sqrt(gaps.sum { (_1 - mean)**2 } / gaps.size).round
      JSON.generate({ t: read_ms + gaps.sum, k: chars, km: mean, ks: sd, p: 0, pm: rand(40..400), f: rand(2..5), wd: 0 })
    end

    # A naive script: everything at once, no keys, webdriver flag set.
    def script_hint = JSON.generate({ t: rand(40..300), k: 0, km: 0, ks: 0, p: 0, pm: 0, f: 0, wd: 1 })
  end

  module Net
    module_function

    # A logical bot address (public-looking documentation ranges: never real hosts), used in the
    # evidence. On the wire (RT_BOTNET=1, service redteam-bots) each logical address is bound to
    # its own REAL source address of the rt-botnet sidecar (<a.b>.240.0/22 of web's subnet): web
    # trusts X-Forwarded-For only from caddy since W8-appsec rl-03, so a header cannot fake a botnet.
    def ip(i, pool: 0) = "#{[203, 198, 100, 192][pool % 4]}.#{[0, 51, 64, 0][pool % 4]}.#{(i / 250) % 250 + 1}.#{i % 250 + 1}"

    POOL = 1024
    @map = {}
    @mu = Mutex.new
    # a random start per run: a bot never reuses last run's address, so an alert still open from
    # the previous run (OpsAlerts dedupes open alerts per key = honeytoken:ip) cannot hide this
    # run's alarm, and no throttle window carries over between runs
    @offset = rand(POOL)

    def botnet? = ENV["RT_BOTNET"] == "1"

    def prefix
      @prefix ||= Addrinfo.getaddrinfo("web", nil, :INET).first.ip_address.split(".").first(2).join(".")
    end

    # logical -> real source address (first come, first served: distinct for up to 1024 bots)
    def bind(logical)
      @mu.synchronize do
        @map[logical] ||= begin
          raise "botnet pool exhausted (#{POOL})" if @map.size >= POOL
          n = (@offset + @map.size) % POOL
          "#{prefix}.#{240 + n / 256}.#{n % 256}"
        end
      end
    end

    def mapping = @mu.synchronize { @map.dup }
  end

  # Every RT::Client of the bots suite that carries an X-Forwarded-For (= "I am this bot") is,
  # in botnet mode, bound to that bot's real source address instead; the header is dropped.
  module BotnetClient
    def request(verb, path, **o)
      if Net.botnet? && (xff = @headers["X-Forwarded-For"])
        self.local_host ||= Net.bind(xff)
        @headers = @headers.reject { |k, _| k == "X-Forwarded-For" }
      end
      super
    end
  end
  RT::Client.prepend(BotnetClient)

  module Web
    module_function

    def client(ip: nil, ua: Human.ua, base: RT::BASE)
      h = { "User-Agent" => ua }
      h["X-Forwarded-For"] = ip if ip
      RT::Client.new(base:, headers: h)
    end

    # Rails answers absolute https:// locations (assume_ssl); the internal path is plain http
    def path(loc) = loc.to_s.sub(%r{\Ahttps?://[^/]+}, "")

    # [type, text] of the first flash toast on a page ("alert" / "notice"), or [nil, ""]
    def flash(html)
      m = html.to_s.match(/class="toast flash (\w+)".*?<div class="msg">(.*?)<\/div>/m)
      m ? [m[1], CGI.unescapeHTML(m[2].gsub(/<[^>]+>/, "")).strip] : [nil, ""]
    end

    def hidden(html, name) = html.to_s[/name="#{Regexp.escape(name)}"[^>]*value="([^"]*)"/, 1] || html.to_s[/value="([^"]*)"[^>]*name="#{Regexp.escape(name)}"/, 1]

    # POST a form the way a browser does: the page's CSRF token, its hidden fields, its PoW.
    def post_form(c, path, page_html, fields, solve_pow: true)
      csrf = page_html[/<meta name="csrf-token" content="([^"]+)"/, 1] || c.csrf
      extra = solve_pow ? RT::PoW.fields(page_html) : {}
      c.request(:post, path, form: { authenticity_token: csrf }.merge(extra).merge(fields))
    end

    def login(c, email, password, solve_pow: true)
      pg = c.page("/session/new")
      r = post_form(c, "/session", pg.body, { email_address: email, password: password }, solve_pow:)
      loc = r.location.to_s
      outcome =
        if r.code == "429" then :throttled
        elsif r.code == "403" then :forbidden
        elsif r.code == "302" && loc.include?("/session/new?email_address") then :pow_required
        elsif r.code == "302" && !loc.include?("/session/new") then :ok
        else
          body = c.get("/session/new").body
          body.include?("locked") ? :locked : body.include?("Too many attempts") ? :throttled : :wrong
        end
      [outcome, r]
    end

    # Re-try a login whose first answer was "pow_required" (the page now carries a challenge).
    def login_with_pow(c, email, password)
      pg = c.page("/session/new?email_address=#{CGI.escape(email)}")
      t0 = RT.now_ms
      r = post_form(c, "/session", pg.body, { email_address: email, password: password })
      [r, RT.now_ms - t0]
    end

    # Web transfer through /transfers/new like a person: read the form, type, submit.
    # Personas live in the sandbox (test) book: switch the browser session to it once.
    def logout(c)
      pg = c.page("/wallet")
      csrf = pg.body[/<meta name="csrf-token" content="([^"]+)"/, 1] || c.csrf
      c.request(:post, "/session", form: { authenticity_token: csrf, _method: "delete" })
      c.instance_variable_set(:@rt_sandbox, nil)
    end

    def sandbox!(c)
      return if c.instance_variable_get(:@rt_sandbox)
      pg = c.page("/wallet")
      csrf = pg.body[/<meta name="csrf-token" content="([^"]+)"/, 1] || c.csrf
      c.request(:post, "/mode", form: { authenticity_token: csrf, _method: "patch", mode: "test" })
      c.instance_variable_set(:@rt_sandbox, true)
    end

    def transfer(c, to, rupees, hint:, step_up: false)
      sandbox!(c)
      pg = c.page(step_up ? "/transfers/new?step_up=1&to=#{CGI.escape(to)}" : "/transfers/new")
      fields = { recipient: to, amount: rupees.to_s, note: "", idempotency_key: hidden(pg.body, "idempotency_key") || SecureRandom.uuid, bh: hint }
      fields[:step_up] = "1" if step_up
      r = post_form(c, "/transfers", pg.body, fields)
      loc = r.location.to_s
      if r.code == "302" && loc =~ %r{/transfers/(tr_[A-Za-z0-9]+)} then [:passed, $1]
      elsif r.code == "302" && loc.include?("step_up=1") then [:step_up, "step_up_required"]
      elsif r.code == "429" then [:blocked, "throttled"]
      elsif r.code == "403" then [:blocked, "forbidden"]
      else
        _, msg = flash(c.get(loc.empty? ? "/transfers/new" : path(loc)).body)
        [:blocked, msg.empty? ? r.code : msg[0, 120]]
      end
    end
  end

  # SOC view: the ops persona reads the alert feed. first_seen[email|merchant|key] = epoch ms.
  class SocFeed
    attr_reader :first_seen, :alerts

    def errors = @errors || {}

    def initialize(ops_email)
      @c = RT::Client.new(headers: { "User-Agent" => Human.ua, "X-Forwarded-For" => "10.250.0.9" })
      @c.login!(ops_email)
      @since = latest_id
      @first_seen = {}
      @alerts = []
      @mu = Mutex.new
    end

    def latest_id = (feed(limit: 1).first || {})["id"].to_i

    def feed(**q)
      r = @c.get("/ops/alerts.json?#{URI.encode_www_form(q)}")
      return r.json.fetch("data", []) if r.ok?
      @mu&.synchronize { (@errors ||= Hash.new(0))[r.code] += 1 }
      []
    end

    def poll!
      rows = feed(since_id: @since, limit: 500)
      now = (Time.now.to_f * 1000).round
      @mu.synchronize do
        rows.sort_by { _1["id"] }.each do |a|
          @since = [@since, a["id"]].max
          @alerts << a.merge("seen_ms" => now)
          [a["user"], a["merchant"], a["rule"]].compact.each { |k| @first_seen[k] ||= now }
        end
      end
      rows.size
    end

    def start!(every: 3)
      @run = true
      @thread = Thread.new { while @run; (poll! rescue nil); sleep every; end }
      self
    end

    def stop! = (@run = false; @thread&.join(10); poll!)

    def first_for(keys, after: 0)
      ks = Array(keys)
      @alerts.select { |a| a["seen_ms"] >= after && ([a["user"], a["merchant"], a["rule"]] & ks).any? }.map { _1["seen_ms"] }.min
    end
    def rules_for(keys) = @alerts.select { Array(keys).include?(_1["user"]) || Array(keys).include?(_1["merchant"]) }.map { _1["rule"] }.tally
  end
end
