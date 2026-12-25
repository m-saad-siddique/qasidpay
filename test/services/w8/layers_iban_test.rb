require "test_helper"

# W8 layers: ISO 13616 IBAN + ISO 7064 MOD 97-10 (Iban) on payees, merchant settlement accounts,
# withdrawals and top-ups. Registry examples come from the SWIFT IBAN Registry.
class LayersIbanTest < ActiveSupport::TestCase
  REGISTRY_EXAMPLES = %w[GB82WEST12345698765432 DE89370400440532013000 FR1420041010050500013M02606 NL91ABNA0417164300
                         PK36SCBL0000001123456702 SA0380000000608010167519 AE070331234567890123456 NO9386011117947
                         BE68539007547034 CH9300762011623852957 TR330006100519786457841326].freeze
  PK = "PK36SCBL0000001123456702".freeze

  test "registry examples are valid; spacing, dashes and case are normalised" do
    REGISTRY_EXAMPLES.each { assert Iban.valid?(_1), _1 }
    assert_equal PK, Iban.normalize(" pk36 scbl 0000 0011-2345 6702 ")
    assert Iban.valid?("pk36 scbl 0000 0011 2345 6702", country: "PK")
    assert_nil Iban.normalize("  ")
  end

  test "every single-character substitution is caught (exhaustive over the PK example)" do
    alphabet = [*"0".."9", *"A".."Z"]
    misses = 0
    PK.length.times do |i|
      alphabet.each do |c|
        next if c == PK[i]
        bad = PK.dup.tap { _1[i] = c }
        misses += 1 if Iban.valid?(bad)
      end
    end
    assert_equal 0, misses
    # the four MOD 97 collisions of a digit -> letter swap on this layout (0 -> O, M, Q; 4 -> K) are
    # caught by the PK format rule (16 digits), not by the checksum
    %w[PK36SCBLO000001123456702 PK36SCBL0000M01123456702 PK36SCBL00000Q1123456702 PK36SCBL0000001123K56702].each do
      assert_equal 1, Iban.mod97(_1)
      assert_match(/wrong format/, Iban.error(_1))
    end
  end

  test "every adjacent transposition is caught" do
    (0...PK.length - 1).each do |i|
      next if PK[i] == PK[i + 1]
      bad = PK.dup.tap { _1[i], _1[i + 1] = _1[i + 1], _1[i] }
      refute Iban.valid?(bad), bad
    end
  end

  test "reasons: length, country, format, checksum, characters" do
    assert_match(/24 characters/, Iban.error("PK36SCBL000000112345670"))
    assert_match(/24 characters/, Iban.error("PK36SCBL00000011234567021"))
    assert_match(/must be a PK IBAN/, Iban.error("GB82WEST12345698765432", country: "PK"))
    assert_match(/wrong format/, Iban.error(Iban.build("PK", "1CBL0000001123456702")))   # bank code must be 4 letters
    assert_match(/check digits/, Iban.error("PK37SCBL0000001123456702"))
    assert_match(/check digits/, Iban.error("PK00QASD0000000000000000"))
    assert_match(/letters and digits/, Iban.error("PK36SCBL00000011234567€2"))
    assert_match(/unknown country/, Iban.error("ZZ12ABCD1234"))
    assert_match(/country code/, Iban.error("123456"))
    assert_equal "is missing", Iban.error(nil)
  end

  test "mod97 is the ISO 7064 value and build() makes valid check digits" do
    assert_equal 1, Iban.mod97("GB82WEST12345698765432")
    assert_equal "PK40MEZN0000001123456702", Iban.build("PK", "MEZN0000001123456702")
    assert Iban.valid?(Iban.build("PK", "HABB0012345678901234"))
  end

  test "beneficiary: checksum typo refused before the bank title fetch" do
    u = user
    called = false
    stub_singleton(BankClient, :post, ->(*) { called = true; { "found" => true, "title" => "Sana Iqbal", "bank" => "Meezan Bank" } }) do
      e = assert_raises(RaastService::Error) { RaastService.add_beneficiary!(user: u, nickname: "Sana", kind: "iban", iban: "PK36SCBL0000001123456720") }
      assert_match(/check digits/, e.message)
      refute called, "a typo'd IBAN must not reach the bank (title fetch = enumeration surface)"
      b = RaastService.add_beneficiary!(user: u, nickname: "Sana", kind: "iban", iban: "pk36 scbl 0000 0011 2345 6702")
      assert_equal PK, b.iban
    end
    assert_equal 1, u.beneficiaries.count
  end

  test "merchant settlement IBAN: validated when set or changed, normalised, nil allowed" do
    m = merchant
    refute m.update(settlement_iban: "PK36SCBL0000001123456703")
    assert_match(/check digits/, m.errors[:settlement_iban].first)
    refute m.update(settlement_iban: "GB82WEST12345698765432")
    assert m.update(settlement_iban: "pk36 scbl 0000 0011 2345 6702")
    assert_equal PK, m.reload.settlement_iban
    assert m.update(settlement_iban: nil)
    # a legacy invalid row does not block unrelated edits (repaired by db/seeds/w8_iban_fix.rb)
    m.update_columns(settlement_iban: "PK36MEZN0000001123456702")
    assert m.reload.update(name: "Renamed")
  end

  test "connected account with a bad settlement IBAN is refused" do
    assert_raises(ActiveRecord::RecordInvalid) do
      ConnectService.create_account!(platform: merchant, name: "Sub Shop #{SecureRandom.hex(2)}", settlement_iban: "PK36SCBL0000001123456700")
    end
  end

  test "withdrawal / top-up to a typo'd IBAN: refused, no money reserved, bank never called" do
    u = user
    fund(u, 10_000_00)
    called = false
    before = JournalEntry.count
    stub_singleton(BankClient, :post, ->(*) { called = true; { "external_ref" => "x" } }) do
      e = assert_raises(BankingService::Error) { BankingService.request_withdrawal!(user: u, amount_minor: 1_000_00, iban: "PK36SCBL0000001123456072", mode: "live") }
      assert_match(/IBAN check digits/, e.message)
      assert_raises(BankingService::Error) { BankingService.request_topup!(user: u, amount_minor: 1_000_00, iban: "PK36SCBL000000112345670", mode: "live") }
    end
    refute called
    assert_equal before, JournalEntry.count
    assert_equal 0, BankTransfer.where(user: u).count
  end

  test "w8_iban_fix repairs the known seed value, clears junk, and is idempotent" do
    a = merchant.tap { _1.update_columns(settlement_iban: "PK36MEZN0000001123456702") }
    b = merchant.tap { _1.update_columns(settlement_iban: "{\"a\" => 1}") }
    script = Rails.root.join("db/seeds/w8_iban_fix.rb")
    out = capture_io { load script }.first
    assert_includes JSON.parse(out.lines.last)["merchants_fixed"], a.id
    assert_equal "PK40MEZN0000001123456702", a.reload.settlement_iban
    assert_nil b.reload.settlement_iban
    second = JSON.parse(capture_io { load script }.first.lines.last)
    assert_equal [[], [], 0], second.values_at("merchants_fixed", "merchants_cleared", "remaining_invalid")
  end
end
