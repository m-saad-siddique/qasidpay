require "test_helper"

# W8 money red team: amount parsing + fee rounding (redteam am-01..04, rd-01).
class W8MoneyAmountsTest < ActiveSupport::TestCase
  TRICKS = ["0x2710", "010000", "0b10011100010000", "0o23420", "10_000", " 10000", "10000\n", "+10000", "-10000", "1e4", "10000.0",
            "1,0000", "١٠٠٠٠", "１００００", "", "abc", "9" * 16].freeze

  test "MinorUnits accepts plain digits and Integers only" do
    assert_equal 10_000, MinorUnits.parse!("10000")
    assert_equal 0, MinorUnits.parse!("0")
    assert_equal 42, MinorUnits.parse!(42)
    TRICKS.each { |t| assert_raises(ArgumentError, t.inspect) { MinorUnits.parse!(t) } }
    [10.5, nil, [1], { a: 1 }, 10**16].each { |v| assert_raises(ArgumentError, v.inspect) { MinorUnits.parse!(v) } }
  end

  test "Kernel#Integer would have read hex/octal amounts - the services no longer do" do
    assert_equal 4096, Integer("010000"), "the trap: octal"
    a, b = user, user
    fund(a, 1_000_00, mode: "test")
    %w[0x2710 010000 10_000].each do |t|
      assert_raises(ArgumentError) { TransfersService.send_money!(sender: a, recipient_handle: b.email_address, amount_minor: t, mode: "test") }
    end
    assert_equal 1_000_00, a.wallet("test").reload.balance_minor
    m = merchant
    assert_raises(ArgumentError) { PaymentsService.create!(merchant: m, mode: "test", amount_minor: "0x2710") }
    assert_raises(ArgumentError) { PayoutsService.create!(merchant: m, mode: "test", amount_minor: "1e30") }
  end

  test "web rupee parser: digits, optional 1-2 decimals, thousands commas; nothing else" do
    c = ApplicationController.new
    { "100" => 100_00, "100.5" => 100_50, "100.05" => 100_05, "1,000" => 1_000_00, " 25 " => 25_00, "0.01" => 1 }.each do |s, v|
      assert_equal v, c.send(:parse_rupees, s), s
    end
    ["1e3", "0x10", "1.000,50", "100.001", "-5", "1e-2", "١٠٠", "１００", "Infinity", "NaN", "0", "0.00", "", nil, "1 000", "+5", "9999999999999"].each do |s|
      assert_nil c.send(:parse_rupees, s), s.inspect
    end
  end

  test "fees are integer and rounded up: splitting a payment never lowers the total fee" do
    m = merchant(fee_bps: 250)
    assert_equal 4, m.fee_for(139)             # 3.475 -> 4 (Float round gave 3)
    assert_equal 3, m.fee_for(100)             # 2.5   -> 3
    assert_equal 2_500, m.fee_for(100_000)     # exact stays exact
    assert_operator 100 * m.fee_for(139), :>=, m.fee_for(13_900)
    rng = Random.new(8)
    500.times do
      a, b = rng.rand(100..5_000_000), rng.rand(100..5_000_000)
      assert_operator m.fee_for(a) + m.fee_for(b), :>=, m.fee_for(a + b), "split #{a}+#{b}"
      assert_operator m.fee_for(a) * 10_000, :>=, a * 250
      assert_operator m.fee_for(a) * 10_000 - a * 250, :<, 10_000
    end
    assert_equal 0, merchant(fee_bps: 0).fee_for(12_345)
  end
end
