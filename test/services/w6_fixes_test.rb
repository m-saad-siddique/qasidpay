require "test_helper"

# W6 fixes: merchant revenue days in the app time zone, Chain::Stats open/failed counts,
# compact amounts for chart centres, webhook endpoints per mode + archive.
class W6FixesTest < ActiveSupport::TestCase
  include ActionView::Helpers::NumberHelper
  include ApplicationHelper

  test "merchant revenue is grouped by the Karachi business day, not the UTC day" do
    m = Factory.merchant(fee_bps: 0)
    c = user.tap { fund(_1, 10_000_00) }
    travel_to Time.zone.parse("2026-12-20 12:00") do
      pis = [["2026-12-20 00:30", 100_00], ["2026-12-20 04:59", 200_00], ["2026-12-19 23:30", 400_00], ["2026-12-20 05:01", 800_00]].map do |at, amt|
        pi, = PaymentsService.create!(merchant: m, mode: "live", amount_minor: amt)
        PaymentsService.confirm!(intent: pi, customer: c)
        pi.reload.update_columns(succeeded_at: Time.zone.parse(at))   # 00:30 PKT = 19:30 UTC the day before
        pi
      end
      series = MerchantStats.compute(m, "live")[:series]
      assert_equal 1_100_00, series[Date.new(2026, 12, 20)], "00:30, 04:59 and 05:01 PKT are all on the 20th"
      assert_equal 400_00, series[Date.new(2026, 12, 19)]
      assert_equal 1_100_00, MerchantStats.compute(m, "live")[:gross_today]
      assert pis.all?(&:persisted?)
    end
  end

  test "chain stats: open and failed legs are counted by status" do
    m = Factory.merchant
    entry = fund(user, 1_00)
    mk = ->(status, i) {
      Chain::Settlement.create!(chain_id: Chain.chain_id, reference: "w6:#{i}", ref_hash: Chain.ref_hash("live", "w6:#{i}"), kind: "instant", mode: "live",
                                merchant: m, merchant_hash: Chain.merchant_hash(m), journal_entry: entry, amount_minor: 1_00, ledger_at: Time.current, status:)
    }
    %w[queued queued sent failed confirmed confirmed confirmed].each_with_index { |s, i| mk.(s, i) }
    s = Chain::Stats.compute
    assert_equal [3, 1, 3], s.values_at(:legs_open, :legs_failed, :legs)
    assert_equal s.except(:head_at), Chain::Stats.current.except(:head_at), "cached wrapper returns the same numbers"
  end

  test "compact amounts never overstate" do
    assert_equal "Rs 35.9k", rs_compact(35_960_00)
    assert_equal "Rs 950", rs_compact(950_00)
    assert_equal "Rs 1L", rs_compact(1_00_000_00)
    assert_equal "Rs 4.2L", rs_compact(4_29_999_00)
    assert_equal "Rs 1.3cr", rs_compact(1_39_00_000_00)
    assert_equal "−Rs 12k", rs_compact(-12_000_00)
  end

  test "the sandbox bank is a sandbox-only webhook target: live http is still refused" do
    m = Factory.merchant
    stub_singleton(SafeHttp, :test_allowlist, -> { ["banksim:4000"] }) do
      SafeHttp.resolver = ->(_) { ["172.18.0.5"] }
      assert m.webhook_endpoints.create(mode: "test", url: "http://banksim:4000/hooks/x").persisted?
      live = m.webhook_endpoints.create(mode: "live", url: "http://banksim:4000/hooks/x")
      refute live.persisted?
      # W8 egress: internal names are refused first ("internal name"); before W8 the https rule fired. Either way: refused.
      assert_match(/https|internal name/, live.errors.full_messages.to_sentence)
      https = m.webhook_endpoints.create(mode: "live", url: "https://banksim:8443/hooks/x")
      assert_match(/private|internal name/, https.errors.full_messages.to_sentence, "https to an internal host is refused too")
    ensure
      SafeHttp.resolver = nil
    end
  end
end
