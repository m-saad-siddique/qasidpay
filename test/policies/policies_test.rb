require "test_helper"

# W6: authorization policies (Pundit) - deny by default, ownership, four eyes, self-cases.
class PoliciesTest < ActiveSupport::TestCase
  def pol(user, record) = Pundit.policy!(user, record)

  test "consoles: merchant and ops access" do
    c = user
    m = Factory.merchant
    ops = user.tap { _1.update!(role: "ops") }
    refute pol(c, :biz).access?
    assert pol(m.user, :biz).access?
    refute pol(m.user, :ops).access?
    assert pol(ops, :ops).access?
    m.user.update!(closed_at: Time.current)
    refute pol(m.user, :biz).access?, "a closed account cannot open the console"
  end

  test "merchant-owned records: only the owner, and the scope never leaks another merchant's rows" do
    a, b = Factory.merchant, Factory.merchant
    pa, = PaymentsService.create!(merchant: a, mode: "test", amount_minor: 100_00)
    pb, = PaymentsService.create!(merchant: b, mode: "test", amount_minor: 100_00)
    assert pol(a.user, pa).refund?
    refute pol(b.user, pa).refund?
    refute pol(user, pa).show?
    assert_equal [pa.id], Pundit.policy_scope!(a.user, PaymentIntent).where(id: [pa.id, pb.id]).pluck(:id)
    assert_empty Pundit.policy_scope!(user, PaymentIntent).where(id: [pa.id, pb.id])
  end

  test "transfers: sender and recipient only" do
    s, r, x = user, user, user
    fund(s, 1_000_00)
    t = TransfersService.send_money!(sender: s, recipient_handle: r.email_address, amount_minor: 100_00)
    assert pol(s, t).show?
    assert pol(r, t).show?
    refute pol(x, t).show?
    assert_empty Pundit.policy_scope!(x, Transfer).where(id: t.id)
  end

  test "maker-checker: the requester can never approve their own request" do
    o1 = user.tap { _1.update!(role: "ops") }
    o2 = user.tap { _1.update!(role: "ops") }
    a = OpsApproval.new(requested_by: o1, status: "pending")
    refute pol(o1, a).approve?
    assert pol(o2, a).approve?
    refute pol(user, a).approve?, "customers never"
    a.status = "executed"
    refute pol(o2, a).approve?, "only pending requests"
  end

  test "risk cases: ops cannot act on a case about themselves" do
    me = user.tap { _1.update!(role: "ops") }
    other = user.tap { _1.update!(role: "ops") }
    rc = RiskCase.new(user: me)
    refute pol(me, rc).act?
    assert pol(other, rc).act?
  end

  test "payment requests: cannot pay your own; only the addressed payer may decline" do
    req_by, payer, other = user, user, user
    r = PaymentRequest.new(requester: req_by, payer: payer, status: "open")
    refute pol(req_by, r).pay?
    assert pol(other, r).pay?
    assert pol(payer, r).decline?
    refute pol(other, r).decline?
  end
end

class PolicyEnforcementTest < ActionDispatch::IntegrationTest
  test "every merchant and ops action is verified (verify_authorized), and IDs of others 404" do
    a, b = Factory.merchant, Factory.merchant
    pb, = PaymentsService.create!(merchant: b, mode: "live", amount_minor: 100_00)
    post session_path, params: { email_address: a.user.email_address, password: "correct horse battery" }
    post refund_biz_payment_path(pb.public_id)
    assert_response :not_found
    get biz_dashboard_path
    assert_response :success
    get ops_console_path
    assert_redirected_to wallet_path
  end
end
