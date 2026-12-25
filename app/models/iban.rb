# W8 layers: IBAN check (ISO 13616-1:2020 + ISO 7064 MOD 97-10).
#   Iban.normalize(" pk36 scbl 0000 0011 2345 6702 ") # => "PK36SCBL0000001123456702"
#   Iban.valid?("PK36SCBL0000001123456702")            # => true   (any registry country)
#   Iban.error("PK37SCBL0000001123456702", country: "PK") # => "check digits do not match (typo?)"
# The checksum catches every single-character error and every swap of two adjacent characters,
# so a mistyped payee/settlement account is refused BEFORE we ask the bank or move money.
# Lengths and BBAN shapes: SWIFT IBAN Registry (release 99). Pakistan: PKkk bbbb cccc cccc cccc cccc,
# 24 characters, bank code 4!a (SBP bank identifier). The registry allows 16!c for the account, but SBP's
# IBAN standard (BPRD circular 2012) uses a zero-padded 16-DIGIT account number, and so do we (the pre-W8
# rule): a letter there is refused, which also closes the only single-substitution blind spot of MOD 97
# on this layout (digit -> similar letter, e.g. 0 -> O, changes 1 digit into 2; 4 such cases on the seed).
module Iban
  LENGTHS = {
    "AD" => 24, "AE" => 23, "AL" => 28, "AT" => 20, "AZ" => 28, "BA" => 20, "BE" => 16, "BG" => 22, "BH" => 22,
    "BI" => 27, "BR" => 29, "BY" => 28, "CH" => 21, "CR" => 22, "CY" => 28, "CZ" => 24, "DE" => 22, "DJ" => 27,
    "DK" => 18, "DO" => 28, "EE" => 20, "EG" => 29, "ES" => 24, "FI" => 18, "FK" => 18, "FO" => 18, "FR" => 27,
    "GB" => 22, "GE" => 22, "GI" => 23, "GL" => 18, "GR" => 27, "GT" => 28, "HR" => 21, "HU" => 28, "IE" => 22,
    "IL" => 23, "IQ" => 23, "IS" => 26, "IT" => 27, "JO" => 30, "KW" => 30, "KZ" => 20, "LB" => 28, "LC" => 32,
    "LI" => 21, "LT" => 20, "LU" => 20, "LV" => 21, "LY" => 25, "MC" => 27, "MD" => 24, "ME" => 22, "MK" => 19,
    "MN" => 20, "MR" => 27, "MT" => 31, "MU" => 30, "NI" => 28, "NL" => 18, "NO" => 15, "OM" => 23, "PK" => 24,
    "PL" => 28, "PS" => 29, "PT" => 25, "QA" => 29, "RO" => 24, "RS" => 22, "RU" => 33, "SA" => 24, "SC" => 31,
    "SD" => 18, "SE" => 24, "SI" => 19, "SK" => 24, "SM" => 27, "SO" => 23, "ST" => 25, "SV" => 28, "TL" => 23,
    "TN" => 24, "TR" => 26, "UA" => 29, "VA" => 22, "VG" => 24, "XK" => 20, "YE" => 30
  }.freeze
  # BBAN structure where we enforce more than length (the countries we pay out to).
  BBAN = { "PK" => /\A[A-Z]{4}\d{16}\z/ }.freeze

  module_function

  # Spaces (incl. NBSP / tabs) and dashes removed, upper-cased; nil for blank.
  def normalize(value) = value.to_s.gsub(/[\s \-]/, "").upcase.presence

  # nil when valid, otherwise a short human reason. `country:` pins the country (e.g. "PK").
  def error(value, country: nil)
    s = normalize(value) or return "is missing"
    return "may contain only letters and digits" unless s.match?(/\A[A-Z0-9]+\z/)
    return "must start with a country code and 2 check digits" unless s.match?(/\A[A-Z]{2}\d{2}/)
    cc = s[0, 2]
    return "must be a #{country} IBAN" if country && cc != country
    len = LENGTHS[cc] or return "has an unknown country code"
    return "must be #{len} characters for #{cc} (got #{s.length})" unless s.length == len
    return "has the wrong format for #{cc}" if BBAN[cc] && !s[4..].match?(BBAN[cc])
    return "check digits do not match (typo?)" unless mod97(s) == 1
    nil
  end

  def valid?(value, country: nil) = error(value, country:).nil?

  # ISO 7064 MOD 97-10: move the first 4 characters to the end, letters -> 10..35, value mod 97.
  # Computed piecewise (remainder + 7 digits at a time, as in ISO 7064 Annex) - no bignum needed.
  def mod97(iban)
    digits = (iban[4..] + iban[0, 4]).each_char.map { _1.to_i(36).to_s }.join
    digits.scan(/.{1,7}/).reduce(0) { |rem, chunk| "#{rem}#{chunk}".to_i % 97 }
  end

  # Check digits for a BBAN (to build test/seed IBANs): Iban.build("PK", "SCBL0000001123456702")
  def build(cc, bban)
    check = 98 - mod97("#{cc}00#{bban}")
    "#{cc}#{format('%02d', check)}#{bban}"
  end

  # ActiveModel validator: `validates_with Iban::Validator, attributes: [:iban], country: "PK"`
  class Validator < ActiveModel::EachValidator
    def validate_each(record, attr, value)
      return if value.blank? && options[:allow_blank]
      msg = Iban.error(value, country: options[:country])
      record.errors.add(attr, msg) if msg
    end
  end
end
