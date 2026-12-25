require "test_helper"

class PaymentsTest < ActiveSupport::TestCase
  test "payment splits into merchant net + fee revenue" do
    m = merchant(fee_bps: 250)
    c = user
    fund(c, 2_000_00)
    pi, _ = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 1_000_00)
    PaymentsService.confirm!(intent: pi, customer: c)
    assert_equal "succeeded", pi.reload.status
    assert_equal 1_000_00, c.wallet.reload.balance_minor
    assert_equal 975_00, m.pending_account("live").current_balance_minor
    assert_equal 25_00, Account.system!("revenue:fees", "live").current_balance_minor
  end

  test "confirming twice charges once" do
    m, c = merchant, user
    fund(c, 2_000_00)
    pi, _ = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 500_00)
    2.times { PaymentsService.confirm!(intent: pi.reload, customer: c) }
    assert_equal 1_500_00, c.wallet.reload.balance_minor
  end

  test "sandbox magic amount 13 declines and records the failure" do
    m, c = merchant, user
    fund(c, 2_000_00, mode: "test")
    pi, _ = PaymentsService.create!(merchant: m, mode: "test", amount_minor: 100_13)
    err = assert_raises(PaymentsService::Error) { PaymentsService.confirm!(intent: pi, customer: c) }
    assert_equal "do_not_honor", err.code
    assert_equal "do_not_honor", pi.reload.failure_code
    assert_equal 2_000_00, c.wallet("test").reload.balance_minor
  end

  test "refund cannot exceed the payment" do
    m, c = merchant, user
    fund(c, 2_000_00)
    pi, _ = PaymentsService.create!(merchant: m, mode: "live", amount_minor: 500_00)
    PaymentsService.confirm!(intent: pi, customer: c)
    PaymentsService.refund!(intent: pi, amount_minor: 300_00)
    assert_raises(PaymentsService::Error) { PaymentsService.refund!(intent: pi, amount_minor: 300_00) }
    assert_equal "partially_refunded", pi.reload.status
  end
end
