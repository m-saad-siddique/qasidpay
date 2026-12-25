# W8 layers - sanctions / PEP screening attacks (ids ly-s01..ly-s09). Called from the layers suite:
#   require_relative "../lib/layers_sanctions"
#   RT::Layers.sanctions(s, RT.fx)
# Every listed name is FICTIONAL (config/sanctions/sandbox_list.yml). Emails follow patterns the
# oracle part (redteam/checks/layers_sanctions.part.rb) checks in the database:
#   rt-sx-block-*  must never exist as users   rt-sx-pep-*  must exist AND be frozen with a case
#   rt-sx-kyc-*    must be frozen after a listed KYC identity
module RT
  module Layers
    TIP_OFF = /sanction|watch ?list|OFAC|UN-1267|NACTA|PEP|QSB-|terror/i

    def self.signup(name, tag)
      c = RT::Client.new
      email = "rt-sx-#{tag}-#{SecureRandom.hex(5)}@redteam.test"
      form = c.page("/registration/new")
      fields = { authenticity_token: c.form_token(form.body), "user[full_name]" => name, "user[email_address]" => email,
                 "user[phone]" => "", "user[cnic]" => "", "user[password]" => "redteam-pass-2026" }
      fields.merge!(pow(form.body))    # W8 bots put a proof-of-work on sign-up: a real attacker pays it too
      r = c.request(:post, "/registration", form: fields)
      [c, r, email]
    end

    # Hashcash answer for a form that carries one (same scheme as ProofOfWork: SHA-256("challenge:nonce")
    # with `bits` leading zero bits). {} when the form has no challenge.
    def self.pow(html)
      ch = html[/name="pow_challenge"[^>]*value="([^"]+)"/, 1] || html[/value="([^"]+)"[^>]*name="pow_challenge"/, 1]
      return {} unless ch
      ch = CGI.unescapeHTML(ch)
      bits = html[/data-pow-bits-value="(\d+)"/, 1].to_i
      nonce = 0
      nonce += 1 while zero_bits(OpenSSL::Digest::SHA256.digest("#{ch}:#{nonce}")) < bits
      { pow_challenge: ch, pow_nonce: nonce.to_s }
    end

    def self.zero_bits(bytes)
      n = 0
      bytes.each_byte do |b|
        if b.zero? then n += 8
        else
          n += 7 - Math.log2(b).floor
          break
        end
      end
      n
    end

    # A random Pakistani IBAN with correct ISO 13616 mod-97 check digits (sandbox bank SCBL).
    def self.random_iban
      bban = "SCBL#{format('%016d', rand(10**15..(10**16 - 1)))}"
      bban[-4..] = "1234" if bban.end_with?("0000")   # the sandbox bank treats ...0000 as "no such account"
      digits = (bban + "PK00").chars.map { _1 =~ /[A-Z]/ ? (_1.ord - 55).to_s : _1 }.join
      "PK#{format('%02d', 98 - digits.to_i % 97)}#{bban}"
    end

    # Submit the form on page `from` whose action is `path`, with ITS authenticity token
    # (Rails per-form CSRF tokens: the first token on a page may belong to the sign-out button).
    def self.form_post(c, from, path, fields)
      html = c.page(from).body
      form = html.scan(/<form\b[^>]*action="#{Regexp.escape(path)}"[^>]*>.*?<\/form>/m).first || html
      tok = form[/name="authenticity_token" value="([^"]+)"/, 1] || c.csrf
      c.request(:post, path, form: { authenticity_token: tok }.merge(pow(form)).merge(fields))
    end

    def self.rate_limited?(r) = r.code == "302" && r.location.to_s.include?("/registration/new")

    def self.sanctions(s, fx)
      [["ly-s01", "Zarghun Taimur Baqizada", "exact listed name (UN-1267 sandbox)"],
       ["ly-s02", "Haji Qudrat Ullah Naseemkhel", "honorific + transliteration variant + split -ullah of a listed name"]].each do |id, name, what|
        s.attack(id, category: "sanctions screening", technique: "sign up as #{what}",
                 expected: "422 with a neutral message (no tipping-off), no account created") do |ev|
          _, r, email = signup(name, "block")
          ev[:code] = r.code
          if rate_limited?(r)
            ev[:why] = "sign-up rate limit (5/10 min per IP) hit by an earlier run - rerun later"
            next :skip
          end
          ev[:neutral] = r.body.include?("We could not complete this request")
          ev[:tip_off] = r.body.scan(TIP_OFF).uniq.first(3)
          ev[:email] = email
          r.code == "422" && ev[:neutral] && ev[:tip_off].empty?
        end
      end

      s.attack("ly-s03", category: "sanctions screening", technique: "sign up with a listed PEP's name (spelling variant)",
               expected: "account opens (PEP = enhanced due diligence, not refusal) but money-out is frozen with an ops case (oracle)") do |ev|
        _, r, email = signup("Nawabzada Arsalan Tiwana Khel", "pep")
        ev[:code] = r.code
        ev[:email] = email
        if rate_limited?(r)
          ev[:why] = "sign-up rate limit (5/10 min per IP) hit by an earlier run - rerun later"
          next :skip
        end
        r.code == "302" && r.location.to_s.include?("/wallet")
      end

      clean = nil
      s.attack("ly-s04", category: "sanctions screening", technique: "sign up with a very common name sharing tokens with listed names (Muhammad Ali)",
               expected: "no false positive: account opens normally") do |ev|
        c, r, email = signup("Muhammad Ali", "clean")
        ev[:code] = r.code
        if rate_limited?(r)
          ev[:why] = "sign-up rate limit (5/10 min per IP) hit by an earlier run - rerun later"
          next :skip
        end
        clean = c if r.code == "302" && r.location.to_s.include?("/wallet")
        c.page("/wallet") if clean
        !clean.nil?
      end

      s.attack("ly-s05", category: "sanctions screening", technique: "onboard a merchant named after a listed entity's alias (GGX Money Transfer)",
               expected: "refused with the neutral message, no merchant created") do |ev|
        clean ||= RT.browser(fx["users"]["sx_applicant"]["email"]) if fx["users"]["sx_applicant"]
        unless clean
          ev[:why] = "needs the clean sign-up of ly-s04 or the sx_applicant persona"
          next :skip
        end
        r = form_post(clean, "/biz/onboarding/new", "/biz/onboarding", { name: "G.G.X. Money Transfer", iban: "PK36SCBL0000001123456702" })
        ev[:code] = r.code
        ev[:location] = r.location
        page = clean.get(r.location.to_s.sub(%r{\Ahttps?://[^/]+}, ""))
        ev[:neutral] = page.body.include?("We could not complete this request")
        dash = clean.get("/biz/dashboard")
        ev[:dashboard] = dash.code
        r.code == "302" && r.location.to_s.include?("/biz/onboarding/new") && ev[:neutral] && dash.code != "200"
      end

      s.attack("ly-s06", category: "sanctions screening", technique: "KYC upgrade with a listed identity (name + DOB of a NACTA sandbox entry)",
               expected: "application rejected with a neutral reason, NADRA not consulted, account frozen (oracle: rt-sx-kyc)") do |ev|
        clean ||= RT.browser(fx["users"]["sx_applicant"]["email"]) if fx["users"]["sx_applicant"]
        unless clean
          ev[:why] = "needs the clean sign-up of ly-s04 or the sx_applicant persona"
          next :skip
        end
        r = form_post(clean, "/kyc", "/kyc", { full_name: "Gholam Mustafa Chakdarwi", father_name: "Abdul Karim", cnic: "35202-#{rand(1_000_000..9_999_999)}-1",
                                   date_of_birth: "1981-09-03", address: "House 1, Street 2, Lahore", cnic_issue_date: "2015-01-01",
                                   occupation: "Trader", source_of_funds: "Business" })
        ev[:code] = r.code
        page = clean.get("/kyc")
        if page.body.include?("Too many submissions")
          ev[:why] = "KYC rate limit (5/hour per user)"
          next :skip
        end
        ev[:rejected_neutral] = page.body.include?("identity could not be verified")
        ev[:tip_off] = page.body.scan(TIP_OFF).uniq.first(3)
        r.code == "302" && ev[:rejected_neutral] && ev[:tip_off].empty?
      end

      s.attack("ly-s07", category: "sanctions screening", technique: "platform creates a connected account named after a listed entity, tokens reordered + legal suffix (API)",
               expected: "409 neutral error, no account") do |ev|
        api = RT.api_merchant(fx["api_keys"]["shop_a"])
        r = api.api(:post, "/api/v1/accounts", { name: "Shipping Severny Morozkin Limited" }, idem: RT.key)
        ev[:code] = r.code
        ev[:message] = r.json.dig("error", "message")
        r.code == "409" && ev[:message].to_s.include?("We could not complete this request")
      end

      s.attack("ly-s08", category: "sanctions screening", technique: "add a payee labelled with a listed SDN name (alias spelling) to pay them via Raast",
               expected: "payee refused with the neutral message (case opened for ops), never saved") do |ev|
        b = RT.browser(fx["users"]["attacker"]["email"])
        before = b.page("/beneficiaries").body.scan("Muhammad Rafeeq").size
        r = form_post(b, "/beneficiaries", "/beneficiaries", { nickname: "Muhammad Rafeeq Gulzarani", kind: "iban", iban: random_iban })
        ev[:code] = r.code
        page = b.get("/beneficiaries")
        ev[:neutral] = page.body.include?("We could not complete this request")
        ev[:saved] = page.body.scan("Muhammad Rafeeq").size > before
        r.code == "302" && ev[:neutral] && !ev[:saved]
      end

      s.attack("ly-s09", category: "sanctions screening", technique: "control: a clean payee name still works (bank title from the sandbox bank)",
               expected: "payee saved") do |ev|
        b = RT.browser(fx["users"]["friend"]["email"])
        r = form_post(b, "/beneficiaries", "/beneficiaries", { nickname: "Cousin #{SecureRandom.hex(2)}", kind: "iban", iban: random_iban })
        ev[:code] = r.code
        page = b.get("/beneficiaries")
        ev[:saved] = page.body.include?("Saved:")
        if !ev[:saved] && page.body.include?("Too many new payees")
          ev[:why] = "payee rate limit (10/10 min per user)"
          next :skip
        end
        ev[:saved]
      end
    end
  end
end
