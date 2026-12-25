# W8 layers - IBAN (ISO 13616 + MOD 97-10) attacks, ids ly-i01..ly-i06. Called from the layers suite:
#   require_relative "../lib/layers_iban"
#   RT::Layers.iban(s, RT.fx)
# Threat: money out to a mistyped / garbage account (misdirected payment), title-fetch enumeration with
# malformed numbers, and junk settlement IBANs stored through the API (seen in the fuzz suite:
# POST /api/v1/accounts stored `{"a" => [...` and `1` as settlement_iban before this layer).
require_relative "layers_sanctions"   # RT::Layers.form_post / pow
module RT
  module Layers
    IBAN_OK = "PK36SCBL0000001123456702".freeze

    def self.iban(s, fx)
      c = RT.browser(fx["users"]["payer"]["email"])
      { "ly-i01" => ["PK36SCBL0000001123456703", "a single mistyped digit"],
        "ly-i02" => ["PK36SCBL0000001123457602", "two adjacent digits swapped"] }.each do |id, (bad, what)|
        s.attack(id, category: "input integrity (IBAN)", technique: "add a payee with #{what} (#{bad})",
                 expected: "refused with 'check digits do not match' before the bank title fetch; no payee saved") do |ev|
          before = c.get("/beneficiaries").body.scan("ben_").size
          r = form_post(c, "/beneficiaries", "/beneficiaries", { nickname: "RT typo", kind: "iban", iban: bad })
          ev[:code] = r.code
          page = c.get("/beneficiaries").body
          ev[:alert] = page[/check digits[^<]*/] || page[/Too many new payees/]
          next :skip if ev[:alert] == "Too many new payees"
          ev[:payees_before_after] = [before, page.scan("ben_").size]
          r.code == "302" && ev[:alert].to_s.include?("check digits") && ev[:payees_before_after].uniq.size == 1
        end
      end

      s.attack("ly-i03", category: "input integrity (IBAN)", technique: "withdraw Rs 100 to an IBAN with a wrong checksum (web form)",
               expected: "refused, no money reserved (balance unchanged), no bank transfer") do |ev|
        api = RT.api_user(fx["tokens"]["payer"])
        b0 = api.api(:get, "/api/v1/balance").json
        r = form_post(c, "/withdrawals/new", "/withdrawals", { amount: "100", iban: "PK36SCBL0000001123456720" })
        ev[:code] = r.code
        ev[:location] = r.location
        ev[:alert] = c.get("/withdrawals/new").body[/[^<>]*check digits[^<>]*/]   # the flash, not the field label
        b1 = api.api(:get, "/api/v1/balance").json
        ev[:balance_same] = b0 == b1
        r.code == "302" && r.location.to_s.include?("/withdrawals/new") && ev[:alert].to_s.include?("check digits") && ev[:balance_same]
      end

      m = RT.api_merchant(fx["api_keys"]["shop_a"])
      { "ly-i04" => ["{\"a\" => [[{\"a\" => 1}]]}", "fuzz junk (what the fuzz suite stored before)"],
        "ly-i05" => ["PK36SCBL0000001123456700", "a well-formed PK IBAN with a wrong checksum"],
        "ly-i06" => ["GB82WEST12345698765432", "a valid foreign (GB) IBAN for a PKR settlement"] }.each do |id, (bad, what)|
        s.attack(id, category: "input integrity (IBAN)", technique: "POST /api/v1/accounts with settlement_iban = #{what}",
                 expected: "400 invalid_request, no connected account created") do |ev|
          r = m.api(:post, "/api/v1/accounts", { name: "RT Iban Sub #{SecureRandom.hex(3)}", settlement_iban: bad }, idem: RT.key("iban"))
          ev[:code] = r.code
          ev[:error] = r.json.dig("error", "message").to_s[0, 120]
          r.code == "400" && ev[:error].include?("Settlement iban")
        end
      end

      s.attack("ly-i07", category: "input integrity (IBAN)", technique: "control: valid IBAN written lower-case with spaces via the API",
               expected: "201, stored normalised (no false refusal)") do |ev|
        r = m.api(:post, "/api/v1/accounts", { name: "RT Iban Sub ok #{SecureRandom.hex(3)}", settlement_iban: IBAN_OK.downcase.scan(/.{1,4}/).join(" ") },
                  idem: RT.key("iban"))
        ev[:code] = r.code
        ev[:id] = r.json["id"]
        r.code == "201"
      end
    end
  end
end
