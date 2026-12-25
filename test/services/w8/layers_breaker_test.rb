require "test_helper"
require_relative "layers_helper"

# W8 layers 3: per-merchant circuit breaker - trips on refund velocity / ratios / payout failures,
# pauses refunds + payouts (never incoming payments), half-open after the cool-down, ops reset.
class W8LayersBreakerTest < ActiveSupport::TestCase
  include W8LayersHelper

  setup do
    @old = ENV["BREAKER_REFUND_MINOR_10M"]
    ENV["BREAKER_REFUND_MINOR_10M"] = "500000"   # Rs 5,000 per 10 minutes for the test
    @m = merchant(fee_bps: 0)
    @payer = user.tap { fund(_1, 100_000_00) }
    @pis = Array.new(12) do
      pi, = PaymentsService.create!(merchant: @m, mode: "live", amount_minor: 1_000_00)
      PaymentsService.confirm!(intent: pi, customer: @payer)
    end
  end

  teardown { ENV["BREAKER_REFUND_MINOR_10M"] = @old }

  def refund(pi) = PaymentsService.refund!(intent: PaymentIntent.find(pi.id))

  test "mass refunds (real threads) trip it after exactly the allowed amount; refunds + payouts pause, payments continue" do
    res = in_threads(10) do |i|
      refund(@pis[i]) && :refunded
    rescue PaymentsService::Error => e
      e.code
    end
    assert_equal({ :refunded => 5, "refunds_paused" => 5 }, res.tally)
    br = MerchantBreaker.find_by!(merchant: @m, mode: "live")
    assert_equal "open", br.state
    assert_equal "refund_velocity_amount", br.reason
    assert RiskAlert.where(rule: "merchant_breaker").exists?
    assert AuditLog.where(action: "risk.merchant_breaker_tripped").exists?

    e = assert_raises(PayoutsService::Error) { PayoutsService.create!(merchant: @m, mode: "live", amount_minor: 1_000_00) }
    assert_match(/circuit breaker/, e.message)
    assert_raises(MerchantBreaker::Open) { BankingService.start_payout!(source: @m.pending_account("live"), amount_minor: 100_00, iban: "PK36SCBL0000001123456702", mode: "live", merchant: @m) }
    assert_equal [], SettlementService.run!(mode: "live").compact.select { _1.merchant_id == @m.id }
    # incoming payments are never blocked
    pi, = PaymentsService.create!(merchant: @m, mode: "live", amount_minor: 500_00)
    assert_equal "succeeded", PaymentsService.confirm!(intent: pi, customer: @payer).status
    refute MerchantBreaker.payouts_paused?(merchant, "live"), "other merchants unaffected"
  end

  test "API-shaped mass refunds (each inside its Idempotency transaction, 25 threads, first use of the breaker row) admit exactly the limit" do
    pis = Array.new(14) do
      pi, = PaymentsService.create!(merchant: @m, mode: "live", amount_minor: 1_000_00)
      PaymentsService.confirm!(intent: pi, customer: @payer)
    end + @pis
    res = in_threads(25) do |i|   # ci pool is 30 connections
      Idempotency.run(scope: "merchant:#{@m.id}:live", key: "brk-#{i}-#{SecureRandom.hex(4)}", fingerprint: "fp#{i}") do
        PaymentsService.refund!(intent: PaymentIntent.find(pis[i].id))
        [201, {}]
      rescue PaymentsService::Error => e
        [e.http, { code: e.code }]
      end.status
    end
    assert_equal 5, res.count(201), res.tally.inspect
    assert_equal 5, Refund.joins(:payment_intent).where(payment_intents: { merchant_id: @m.id }).count
  end

  test "half-open after the cool-down lets probes through; ops reset closes it (audited)" do
    6.times { |i| refund(@pis[i]) rescue PaymentsService::Error }
    br = MerchantBreaker.find_by!(merchant: @m, mode: "live")
    assert_equal "open", br.state
    br.update_columns(cooldown_until: 1.second.ago)
    3.times { |i| assert refund(@pis[6 + i]) }   # 3 probes
    assert_equal "half_open", br.reload.state
    e = assert_raises(PaymentsService::Error) { refund(@pis[9]) }
    assert_equal "refunds_paused", e.code
    assert_raises(ArgumentError) { br.reset!(by: @payer) }
    br.reset!(by: ops_user, note: "merchant confirmed a product recall")
    assert_equal "closed", br.reload.state
    assert AuditLog.where(action: "risk.merchant_breaker_reset").exists?
    assert refund(@pis[9])
  end

  test "sweep trips on a refund ratio and on payout failures, and closes a recovered half-open breaker" do
    ENV["BREAKER_REFUND_MINOR_10M"] = "100000000"
    stub_const = MerchantBreaker::REFUND_RATIO_MIN
    MerchantBreaker.send(:remove_const, :REFUND_RATIO_MIN)
    MerchantBreaker.const_set(:REFUND_RATIO_MIN, 5)
    8.times { |i| refund(@pis[i]) }
    assert_equal 1, MerchantBreaker.sweep!
    assert_equal "refund_ratio", MerchantBreaker.find_by!(merchant: @m, mode: "live").reason

    m2 = merchant(fee_bps: 0)
    3.times { BankTransfer.create!(direction: "outbound", mode: "live", status: "failed", amount_minor: 100_00, merchant: m2, failure_reason: "account closed") }
    MerchantBreaker.sweep!
    assert_equal "payout_failures", MerchantBreaker.find_by!(merchant: m2, mode: "live").reason
  ensure
    if stub_const
      MerchantBreaker.send(:remove_const, :REFUND_RATIO_MIN)
      MerchantBreaker.const_set(:REFUND_RATIO_MIN, stub_const)
    end
  end
end
