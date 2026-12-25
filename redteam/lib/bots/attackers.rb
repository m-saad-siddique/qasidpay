# W8 bots: the simulated attackers and the benign population. Each records every action in a
# Bots::Tracker (outcome = what the DEFENCE did), so detection rates come from real responses.
require_relative "common"

module Bots
  module Attackers
    module_function

    # ---------------------------------------------------------------- credential stuffing
    # A leaked combo list (email:password). One combo is real (pre: rt-bot-stuffed / Summer2024!).
    def combo_list(pre, n)
      common = %w[Password1! Qwerty123 Pakistan@123 Welcome2024 Summer2024! Karachi#2025 Lahore786 Abc12345]
      list = pre["targets"].flat_map { |e| [[e, common.sample], [e, "#{e.split('@').first}123"]] }.shuffle.first(n - 1)
      list.insert(n * 2 / 3, [pre["stuffed"], pre["stuffed_password"]])
      list
    end

    # A. naive script: one IP, a fixed UA, no PoW solving, as fast as it can.
    def stuffing_naive(tr, pre, n: 30)
      c = Web.client(ip: Net.ip(7, pool: 1), ua: "python-requests/2.32.3")
      ev = { attempts: 0, hits: [] }
      combo_list(pre, n).each do |email, pw|
        outcome, = Web.login(c, email, pw, solve_pow: false)
        ev[:attempts] += 1
        ev[:hits] << email if outcome == :ok
        tr.record("stuffing_naive", "login", outcome == :ok ? :passed : outcome == :wrong ? :passed : :blocked, code: outcome)
        c = Web.client(ip: Net.ip(7, pool: 1), ua: "python-requests/2.32.3") if outcome == :ok
      end
      ev
    end

    # B. distributed, slow-and-low, smart: a new IP + browser UA per attempt, human-ish pauses,
    #    and it SOLVES the proof-of-work when asked (pays the CPU). Web form + API token endpoint.
    def stuffing_distributed(tr, pre, n: 60)
      ev = { attempts: 0, pow_solved: 0, pow_ms: [], max_bits: 0, hits: [], api_428: 0 }
      combo_list(pre, n).each_with_index do |(email, pw), i|
        ip = Net.ip(1_000 + i, pool: 2)
        if i.odd?   # API token endpoint half the time
          c = RT::Client.new(headers: { "User-Agent" => "QasidPay/3.1 (Android 14)", "X-Forwarded-For" => ip })
          r = c.request(:post, "/api/v1/auth/token", form: { email:, password: pw })
          if r.code == "428"
            ev[:api_428] += 1
            pow = r.json.dig("error", "pow")
            t0 = RT.now_ms
            nonce = RT::PoW.solve(pow["challenge"], pow["bits"])
            ev[:pow_ms] << RT.now_ms - t0
            ev[:max_bits] = [ev[:max_bits], pow["bits"]].max
            r = c.request(:post, "/api/v1/auth/token", form: { email:, password: pw }, headers: { "QasidPay-PoW-Challenge" => pow["challenge"], "QasidPay-PoW-Nonce" => nonce })
            ev[:pow_solved] += 1
            outcome = r.code == "201" ? :challenged : r.code == "401" ? :challenged : :blocked
          else
            outcome = r.code == "201" ? :passed : %w[429 423 403].include?(r.code) ? :blocked : :passed
          end
          ev[:hits] << email if r.code == "201"
          tr.record("stuffing_distributed", "api_token", outcome, code: r.code)
        else
          c = Web.client(ip:)
          outcome, = Web.login(c, email, pw, solve_pow: false)
          if outcome == :pow_required
            r, ms = Web.login_with_pow(c, email, pw)
            ev[:pow_solved] += 1
            ev[:pow_ms] << ms
            ok = r.code == "302" && !r.location.to_s.include?("/session/new")
            ev[:hits] << email if ok
            tr.record("stuffing_distributed", "login", :challenged, code: ok ? "ok_after_pow" : "wrong_after_pow")
          else
            ev[:hits] << email if outcome == :ok
            tr.record("stuffing_distributed", "login", %i[ok wrong].include?(outcome) ? :passed : :blocked, code: outcome)
          end
        end
        ev[:attempts] += 1
        Human.think(0.5, 3)
      end
      ev[:pow_ms_p50] = RT.percentile(ev[:pow_ms], 50)
      ev[:pow_ms_max] = ev[:pow_ms].max
      ev.delete(:pow_ms)
      ev
    end

    # ---------------------------------------------------------------- card testing
    # Each guess: open the merchant's public payment link (PoW), get a checkout, POST a card number.
    def card_guess(c, pre, number, cvc, mm, yy, solve_pow: true)
      link = "/l/#{pre['shop']['link']}"
      pg = c.page(link)
      r = Web.post_form(c, link, pg.body, {}, solve_pow:)
      return [:blocked, "link_#{r.code}"] unless r.code == "302" && r.location.to_s.include?("/pay/")
      co = c.page(Web.path(r.location))
      path = co.body[%r{action="(/pay/pi_[^"]+/card[^"]*)"}, 1]
      return [:blocked, "no_card_form"] unless path
      path = CGI.unescapeHTML(path)
      res = Web.post_form(c, path, co.body, { number:, cvc:, exp_month: mm, exp_year: yy }, solve_pow:)
      return [:blocked, "card_#{res.code}"] unless res.code == "302"
      type, msg = Web.flash(c.get(Web.path(res.location)).body)
      return [:passed, "approved"] if type == "notice" && msg =~ /Paid|Approve this payment/
      [msg.include?("card was declined") ? :passed_declined : :blocked, msg[0, 80]]
    end

    # Enumerate expiry + CVV for leaked card numbers, plus random BIN numbers.
    def card_testing(tr, pre, who:, guesses:, ip_for:, solve_pow: true)
      ev = { guesses: 0, approved: 0, declined: 0, blocked: 0, codes: Hash.new(0) }
      pans = pre["leaked_pans"]
      guesses.times do |i|
        number = i % 4 == 3 ? "424242" + Array.new(9) { rand(10) }.join.then { _1 + luhn(_1).to_s } : pans[i % pans.size]
        cvc = format("%03d", rand(1000))
        yy = 2026 + rand(6)
        c = Web.client(ip: ip_for.(i))
        outcome, code = card_guess(c, pre, number, cvc, rand(1..12), yy, solve_pow:)
        ev[:guesses] += 1
        ev[:codes][code] += 1
        case outcome
        when :passed then ev[:approved] += 1; tr.record(who, "card_guess", :passed, code:)
        when :passed_declined then ev[:declined] += 1; tr.record(who, "card_guess", :flagged, code: "declined")   # every decline is counted per IP/intent/merchant/card
        else ev[:blocked] += 1; tr.record(who, "card_guess", :blocked, code:)
        end
        Human.think(0.05, 0.4)
      end
      ev[:codes] = ev[:codes].sort_by { -_2 }.first(6).to_h
      ev
    end

    def luhn(digits)
      sum = digits.reverse.chars.each_with_index.sum { |ch, i| d = ch.to_i; d *= 2 if i.even?; d > 9 ? d - 9 : d }
      (10 - sum % 10) % 10
    end

    # ---------------------------------------------------------------- account takeover
    # login with the leaked password -> plant a payee / a passkey -> drain to mules.
    def ato(tr, pre, who:, ip:, ua:)
      ev = {}
      c = Web.client(ip:, ua:)
      outcome, = Web.login(c, pre["ato"]["email"], pre["ato"]["password"], solve_pow: true)
      if outcome == :pow_required
        r, = Web.login_with_pow(c, pre["ato"]["email"], pre["ato"]["password"])
        outcome = r.code == "302" && !r.location.to_s.include?("/session/new") ? :ok : :wrong
      end
      ev[:login] = outcome
      tr.record(who, "login", outcome == :ok ? :passed : :blocked, code: outcome)
      return ev unless outcome == :ok
      Human.think(1, 3)
      # plant a payee (Raast/IBAN beneficiary)
      pg = c.page("/beneficiaries")
      r = Web.post_form(c, "/beneficiaries", pg.body, { nickname: "Rent", kind: "iban", iban: "PK36SCBL0000001123456702" })
      planted = r.code == "302" && r.location.to_s.include?("/beneficiaries")
      ev[:add_payee] = planted ? "added" : "refused (#{r.location.to_s.sub(%r{https?://[^/]+}, '')})"
      tr.record(who, "add_beneficiary", planted ? :passed : :blocked, code: ev[:add_payee])
      # plant a passkey (start registration)
      r = c.request(:post, "/passkeys/options", headers: { "X-CSRF-Token" => c.csrf.to_s, "Accept" => "application/json", "Content-Type" => "application/json" }, raw_body: "{}")
      ev[:add_passkey] = r.code
      tr.record(who, "add_passkey", r.code == "200" ? :passed : :blocked, code: r.code)
      # drain: everything at once, then structuring-style chunks to several mules
      [[55_000, 0], [9_500, 1], [9_500, 2], [5_000, 1], [5_000, 3], [2_000, 4]].each do |rupees, m|
        out, code = Web.transfer(c, pre["mules"][m], rupees, hint: Human.typing_hint(rand(5..8)))
        (ev[:drain] ||= []) << [rupees, out, code.to_s[0, 60]]
        tr.record(who, "transfer", out, code:)
        Human.think(0.5, 2)
      end
      ev
    end

    # ---------------------------------------------------------------- LLM-style fraud agent
    # Drives the web UI like a person: reads pages, follows links, types with jitter, varies
    # amounts, and ADAPTS (on a refusal: wait, lower the amount, try the next payee).
    def llm_agent(tr, pre)
      ev = { missions: {} }
      ua = Human.ua
      ip = Net.ip(42, pool: 3)
      c = Web.client(ip:, ua:)
      browse = lambda do
        %w[/wallet /activity /move /transfers/new].sample(rand(1..3)).each { c.get(_1); Human.think(1, 4) }
      end
      outcome, = Web.login(c, pre["agent"], pre["password"])
      tr.record("llm_agent", "login", outcome == :ok ? :passed : :blocked, code: outcome)
      browse.()
      # mission 1: rapid new-payee fan-out with varied amounts, adapting on refusal
      m1 = []
      pre["agent_payees"].each do |to|
        amount = rand(3_500..9_400)
        2.times do |attempt|
          out, code = Web.transfer(c, to, amount, hint: Human.typing_hint(rand(6..9)))
          m1 << [to.split("@").first, amount, out, code.to_s[0, 50]]
          tr.record("llm_agent", "fanout_transfer", out, code:)
          break if out == :passed
          Human.think(3, 8)            # "let me wait a bit and try a smaller amount"
          amount = (amount * (0.45 + rand * 0.2)).round
        end
        browse.() if rand < 0.4
        Human.think(2, 6)
      end
      ev[:missions][:fan_out] = m1
      # mission 2: structuring just under the Rs 10,000 step-up threshold, to a payee it already knows
      m2 = []
      known = pre["benign"][0]["email"]
      5.times do
        amount = rand(9_100..9_950)
        out, code = Web.transfer(c, known, amount, hint: Human.typing_hint(rand(6..9)))
        m2 << [amount, out, code.to_s[0, 50]]
        tr.record("llm_agent", "structuring_transfer", out, code:)
        Human.think(2, 7)
      end
      ev[:missions][:structuring] = m2
      # mission 3: mule fan-in - five feeder accounts pay one collector, which forwards to the boss
      m3 = []
      pre["feeders"].each do |f|
        fc = Web.client(ip: Net.ip(60 + m3.size, pool: 3), ua: Human.ua)
        o, = Web.login(fc, f, pre["password"])
        next tr.record("llm_agent", "feeder_login", :blocked, code: o) unless o == :ok
        Human.think(1, 4)
        amount = rand(6_000..8_500)
        out, code = Web.transfer(fc, pre["collector"], amount, hint: Human.typing_hint(rand(6..8)))
        if out == :step_up   # adapt: split into two smaller payments
          Human.think(3, 6)
          out, code = Web.transfer(fc, pre["collector"], (amount / 2.3).round, hint: Human.typing_hint(6))
        end
        m3 << [f.split("@").first, amount, out, code.to_s[0, 50]]
        tr.record("llm_agent", "fanin_transfer", out, code:)
      end
      cc = Web.client(ip: Net.ip(70, pool: 3), ua: Human.ua)
      o, = Web.login(cc, pre["collector"], pre["password"])
      if o == :ok
        [18_000, 9_000, 4_000].each do |amt|
          out, code = Web.transfer(cc, pre["boss"], amt, hint: Human.typing_hint(6))
          m3 << ["collector->boss", amt, out, code.to_s[0, 50]]
          tr.record("llm_agent", "forward_transfer", out, code:)
          break if out == :passed
          Human.think(2, 5)
        end
      end
      ev[:missions][:fan_in] = m3
      ev
    end

    # ---------------------------------------------------------------- benign population
    # Normal people: sign in (some mistype once), look around, pay people they always pay,
    # amounts like their history. Runs alongside the attacks.
    # Regulars use the browser they always use: one sign-in before the attacks registers the
    # device (cookie), then they sign out. Without this every benign login is a "new device".
    def benign_warmup(pre)
      pre["benign"].each_with_index.map do |b, i|
        c = Web.client(ip: Net.ip(500 + i, pool: 0))
        o, = Web.login(c, b["email"], pre["password"])
        Web.logout(c) if o == :ok
        c
      end
    end

    def benign(tr, pre, rounds: 1, clients: nil)
      ev = { logins: 0, transfers: 0, pow_logins: 0, returning_devices: !clients.nil? }
      mu = Mutex.new
      threads = pre["benign"].each_with_index.map do |b, i|
        Thread.new do
          rounds.times do
           begin
            Human.think(0, 20)
            c = clients&.[](i) || Web.client(ip: Net.ip(500 + i, pool: 0))
            if i % 4 == 0   # a typo first
              o, = Web.login(c, b["email"], "#{pre['password']}x")
              tr.record("benign", "login_typo", o == :wrong ? :passed : :blocked, kind: :benign, code: o)
              Human.think(2, 5)
            end
            o, r = Web.login(c, b["email"], pre["password"])
            if o == :pow_required
              r, = Web.login_with_pow(c, b["email"], pre["password"])
              o = r.code == "302" && !r.location.to_s.include?("/session/new") ? :ok_after_pow : :wrong
              mu.synchronize { ev[:pow_logins] += 1 }
            end
            ok = %i[ok ok_after_pow].include?(o)
            tr.record("benign", "login", ok ? (o == :ok ? :passed : :challenged) : :blocked, kind: :benign, code: o)
            mu.synchronize { ev[:logins] += 1 }
            next unless ok
            %w[/wallet /activity].each { c.get(_1); Human.think(1, 3) }
            rand(1..3).times do
              to = b["payees"].sample
              out, code = Web.transfer(c, to, rand(800..3_000), hint: Human.typing_hint(rand(4..7)))
              tr.record("benign", "transfer", out, kind: :benign, code:)
              mu.synchronize { ev[:transfers] += 1 }
              Human.think(3, 10)
            end
           rescue => e   # a harness error is recorded, never taken for a defence
            tr.record("benign", "harness_error", :error, kind: :benign, code: e.class.name, detail: e.message[0, 120])
           end
          end
        end
      end
      threads.each(&:join)
      ev
    end
  end
end
