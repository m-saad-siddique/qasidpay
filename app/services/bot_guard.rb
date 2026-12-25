# W8 bots: the shared state + switches behind every anti-automation defence
# (docs/upgrade/W8-parts/bots.md).
#
#   counters   fixed 1-minute buckets in Redis (all Puma workers and containers share them;
#              MemoryStore in tests). login failures per IP / per email / globally, card-test
#              declines per IP / merchant / intent.
#   blocks     BotGuard.block!(ip) -> Rack::Attack refuses the IP for a while (honeytokens do this).
#   decisions  pow_bits_for(...) = how hard the proof-of-work is right now for this caller
#              (0 = none); login_risk(...) = 0-100 risk of a successful sign-in, stored on the session.
#
# Server-side signals only. Client hints (behaviour_controller.js) are read by BehaviourRisk and
# are worth a few points at most - an attacker controls them.
module BotGuard
  module_function

  # Enforcement is on everywhere except the test env, where only the tests that exercise the
  # defences turn it on (BotGuard.with_enforcement { ... }) - the other suites' sign-in loops
  # must not suddenly meet a proof-of-work.
  def enforce? = Thread.current[:bot_guard_enforce].nil? ? DEFAULT_ENFORCE : Thread.current[:bot_guard_enforce]
  DEFAULT_ENFORCE = ENV.fetch("BOT_DEFENCES", Rails.env.test? ? "off" : "on") == "on"

  def with_enforcement(on = true)
    prev = Thread.current[:bot_guard_enforce]
    Thread.current[:bot_guard_enforce] = on
    yield
  ensure
    Thread.current[:bot_guard_enforce] = prev
  end

  def env_i(name, default) = Integer(ENV.fetch("BOT_#{name}", default))

  POW_BASE_BITS     = env_i("POW_BASE_BITS", 14)      # ~16k SHA-256 on average: ~0.2-0.6 s in a browser
  POW_ATTACK_BITS   = env_i("POW_ATTACK_BITS", 18)    # under attack: ~260k (~3-8 s browser, ~0.3 s native)
  POW_MAX_BITS      = 22
  LOGIN_POW_AFTER   = env_i("LOGIN_POW_AFTER", 3)     # failures (per IP or per email, 15 min) before login needs PoW
  ATTACK_FAILURES   = env_i("ATTACK_FAILURES", 15)    # global login failures in 5 min = "under attack" (tune to normal traffic)
  POW_REFUSED_ALERT = 5                               # unsolved / bad PoW answers from one IP in 10 min -> SOC alert
  STEP_UP_ALERT     = 3                               # money-out step-ups NOT passed per user / hour -> SOC alert
  ATTACK_RATIO      = 0.5                             # ... and at least half of all attempts fail
  CARD_IP_LIMIT     = env_i("CARD_IP_LIMIT", 5)       # card-number declines per IP / 15 min before it is refused
  CARD_INTENT_LIMIT = 3                               # declines on one payment intent -> intent is cancelled
  CARD_MERCHANT_ATTACK = env_i("CARD_MERCHANT_ATTACK", 10)  # declines at one merchant / 10 min = card-testing attack
  BLOCK_TTL         = env_i("BLOCK_TTL_S", 900).seconds

  # ---------------- store ----------------
  def store
    @store ||= if ENV["REDIS_URL"].present?
      ActiveSupport::Cache::RedisCacheStore.new(url: SecureBoot::RedisUrl.call, namespace: "bots", pool: { size: 16, timeout: 1 },
                                               error_handler: ->(**) { Thread.current[:bot_guard_redis_error] = true })
    else
      ActiveSupport::Cache::MemoryStore.new(size: 16.megabytes)
    end
  end

  def reset! = store.clear

  def minute(t = Time.current) = t.to_i / 60

  def bump(name, key, ttl: 20.minutes)
    store.increment("#{name}:#{key}:#{minute}", 1, expires_in: ttl)
  end

  # Sum of the last `minutes` 1-minute buckets (one round trip: read_multi).
  def count(name, key, minutes)
    now = minute
    keys = (0...minutes).map { "#{name}:#{key}:#{now - _1}" }
    # raw: Redis INCRBY stores a bare integer, which the normal (deserialising) read cannot
    # decode - it silently returned nothing (found by the bots suite; MemoryStore in tests hid it)
    store.read_multi(*keys, raw: true).values.sum(&:to_i)
  end

  # Single-use marker. Redis SET NX EX; when Redis errors (or in tests) the bot_nonces table
  # takes over, so a replay is refused even with Redis down (fail closed, still cross-worker).
  def claim_once(scope, nonce, ttl:)
    Thread.current[:bot_guard_redis_error] = nil
    if ENV["REDIS_URL"].present?
      ok = store.write("once:#{scope}:#{nonce}", 1, unless_exist: true, expires_in: ttl)
      return ok unless Thread.current[:bot_guard_redis_error]
    end
    BotNonce.claim(scope, nonce, ttl:)
  end

  # ---------------- blocks ----------------
  def block!(ip, reason:, ttl: BLOCK_TTL)
    return if ip.blank?
    store.write("block:#{ip}", reason.to_s[0, 80], expires_in: ttl)
    Rails.logger.warn("[bots] blocked #{ip} for #{ttl.to_i}s: #{reason}")
  end

  # Enforcement off (the test env by default) = no IP is refused: a honeytoken test that trips a
  # block for 127.0.0.1 must not 403 every later integration test in the same process.
  def blocked?(ip) = enforce? && ip.present? && store.read("block:#{ip}").present?
  def unblock!(ip) = store.delete("block:#{ip}")

  # ---------------- login ----------------
  def normal_email(email) = OpenSSL::Digest::SHA256.hexdigest(email.to_s.strip.downcase)[0, 24]

  def login_failed!(ip:, email:)
    ip_n = bump("lf_ip", ip)
    bump("lf_email", normal_email(email))
    bump("lf_all", "g")
    # SOC visibility: one ops alert per attack window (global) and per noisy source
    alert_once!("credential_stuffing", "window:#{minute / 10}", "login attack: #{count('lf_all', 'g', 5)} failed sign-ins in 5 min across many sources") if under_login_attack?
    alert_once!("credential_stuffing_ip", "ip:#{ip}:w#{minute / 10}", "#{ip_n} failed sign-ins from #{ip} this minute") if ip_n.to_i == 3 * LOGIN_POW_AFTER
  end

  # A client that keeps posting without a valid proof-of-work is a script (no JS / no solver):
  # nothing to check, but the SOC should see it.
  def pow_refused!(scope:, ip:)
    n = bump("pr_ip", ip)
    return unless count("pr_ip", ip, 10) == POW_REFUSED_ALERT || n.to_i == 3 * POW_REFUSED_ALERT
    rule = scope.to_s == "login" ? "credential_stuffing_ip" : "bot_pow_refused"
    alert_once!(rule, "ip:#{ip}:w#{minute / 10}", "#{POW_REFUSED_ALERT}+ #{scope} attempts from #{ip} without a valid proof-of-work in 10 min (script / no JS)")
  end

  # Behaviour step-ups the payer could not pass, again and again: an account takeover or an agent
  # probing the limits. One SOC alert per user per hour (the money already did not move).
  def step_up_required!(user)
    bump("su_user", user.id, ttl: 2.hours)
    return unless count("su_user", user.id, 60) >= STEP_UP_ALERT
    return unless store.write("alerted:step_up:#{user.id}:#{Time.current.to_i / 3600}", 1, unless_exist: true, expires_in: 2.hours)
    RiskEngine.flag(user, "behaviour_step_up_repeated", "medium", :review, "#{STEP_UP_ALERT}+ payments needed a step-up the payer did not give within the hour", step_ups: count("su_user", user.id, 60))
  end

  # OpsAlerts.raise! at most once per key (a Redis NX flag first, so a flood costs no DB queries).
  def alert_once!(rule, key, message)
    return unless store.write("alerted:#{rule}:#{key}", 1, unless_exist: true, expires_in: 1.hour)
    OpsAlerts.raise!(rule, key:, message:)
  end

  def login_ok!(ip:)
    bump("lok_ip", ip)
    bump("lok_all", "g")
  end

  def under_login_attack?
    fails = count("lf_all", "g", 5)
    return false if fails < ATTACK_FAILURES
    fails >= ATTACK_RATIO * (fails + count("lok_all", "g", 5))
  end

  # 0 = no proof-of-work needed for this login attempt.
  def login_pow_bits(ip:, email:)
    return 0 unless enforce?
    attack = under_login_attack?
    ip_f = count("lf_ip", ip, 15)
    em_f = email.present? ? count("lf_email", normal_email(email), 15) : 0
    return 0 unless attack || ip_f >= LOGIN_POW_AFTER || em_f >= LOGIN_POW_AFTER
    bits = attack ? POW_ATTACK_BITS : POW_BASE_BITS
    bits += 2 if ip_f >= 10
    bits.clamp(0, POW_MAX_BITS)
  end

  AUTOMATION_UA = /curl|wget|python|httpx|aiohttp|go-http|okhttp|java\/|libwww|scrapy|headless|phantom|selenium|playwright|puppeteer|node-fetch|axios|ruby|httpclient|redteam|^$/i

  # Risk of a SUCCESSFUL sign-in (0-100). The session keeps it; money-out and new
  # credentials/payees from a risky session need a step-up or are refused (BehaviourRisk).
  Risk = Data.define(:score, :reasons)
  def login_risk(ip:, email:, user_agent:, new_device:, prior_failures:)
    r = []
    r << ["ip_failures", 40] if count("lf_ip", ip, 15) >= LOGIN_POW_AFTER
    r << ["login_attack", 30] if under_login_attack?
    r << ["automation_ua", 20] if user_agent.to_s.match?(AUTOMATION_UA)
    r << ["new_device", 10] if new_device
    r << ["email_failures", 10] if prior_failures.to_i >= 2
    Risk.new(score: r.sum(&:last).clamp(0, 100), reasons: r.map(&:first))
  end

  # ---------------- card testing ----------------
  def card_declined!(ip:, merchant_id:, intent_id:)
    bump("cd_ip", ip)
    bump("cd_m", merchant_id)
    bump("cd_pi", intent_id, ttl: 2.hours)
  end

  def card_ip_blocked?(ip) = enforce? && count("cd_ip", ip, 15) >= CARD_IP_LIMIT
  def card_intent_burned?(intent_id) = count("cd_pi", intent_id, 120) >= CARD_INTENT_LIMIT
  def card_attack_on?(merchant_id) = count("cd_m", merchant_id, 10) >= CARD_MERCHANT_ATTACK

  def card_pow_bits(merchant_id:)
    return 0 unless enforce?
    card_attack_on?(merchant_id) ? POW_ATTACK_BITS + 2 : POW_BASE_BITS
  end

  # Anonymous high-cost endpoints (sign-up, payment-link attempts): always a light PoW,
  # harder when the endpoint is busy from this IP.
  def anon_pow_bits(name, ip)
    return 0 unless enforce?
    n = count("anon_#{name}", ip, 10)
    (n >= 10 ? POW_ATTACK_BITS : POW_BASE_BITS).clamp(0, POW_MAX_BITS)
  end

  def anon_hit!(name, ip) = bump("anon_#{name}", ip)
end
