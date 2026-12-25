require "test_helper"

# Every new W4 page renders for the right role, and the hosted pages work signed out.
class W4PagesTest < ActionDispatch::IntegrationTest
  setup do
    @m = merchant
    @owner = @m.user
    post session_path, params: { email_address: @owner.email_address, password: "correct horse battery" }
  end

  test "wallet pages render" do
    stub_bank do
      [currencies_path, beneficiaries_path, scheduled_transfers_path, bills_path, new_split_bill_path, pots_path, insights_path,
       notifications_path, kyc_path, my_subscriptions_path, card_path].each do |path|
        get path
        assert_response :success, "#{path} -> #{response.status}"
      end
    end
  end

  test "biz pages render" do
    patch mode_path, params: { mode: "test" }
    [biz_payment_links_path, biz_disputes_path, biz_connected_accounts_path, biz_plans_path, biz_subscriptions_path,
     biz_test_clocks_path, biz_invoices_path, biz_payouts_path, docs_path].each do |path|
      get path
      assert_response :success, "#{path} -> #{response.status}"
    end
  end

  test "ops pages need an ops user" do
    get ops_risk_cases_path
    assert_redirected_to wallet_path
    @owner.update!(role: "ops")
    [ops_risk_cases_path, ops_kyc_applications_path, ops_disputes_path].each { get(_1); assert_response :success }
  end

  test "payment link -> checkout; invoice + subscribe pages open signed out" do
    link = @m.payment_links.create!(mode: "test", description: "Open amount")
    inv = InvoicesService.create!(merchant: @m, mode: "test", items: [{ "description" => "x", "amount" => 1_000_00 }], due_date: Date.current + 3)
    plan = @m.plans.create!(mode: "test", name: "Club", amount_minor: 500_00)
    delete session_path
    get payment_link_page_path(link.public_id)
    assert_response :success
    post payment_link_page_path(link.public_id), params: { amount: "750" }
    assert_match %r{/pay/pi_}, response.location
    get invoice_page_path(inv.token)
    assert_response :success
    get subscribe_page_path(plan.public_id)
    assert_response :success
  end

  test "a customer can subscribe with consent, then revoke the mandate" do
    plan = @m.plans.create!(mode: "live", name: "Club", amount_minor: 500_00)
    c = user
    fund(c, 1_000_00)
    delete session_path
    post session_path, params: { email_address: c.email_address, password: "correct horse battery" }
    post subscribe_page_path(plan.public_id), params: { consent: "0" }
    assert_equal 0, Subscription.count
    post subscribe_page_path(plan.public_id), params: { consent: "1" }
    assert_equal 1, Subscription.where(user: c, status: "active").count
    assert_equal 500_00, c.wallet.reload.balance_minor
    post revoke_mandate_my_subscriptions_path(mandate_id: c.mandates.first.public_id)
    assert_equal ["revoked", "canceled"], [c.mandates.first.status, Subscription.last.status]
  end

  private

  def stub_bank(&)
    stub_singleton(BankClient, :get, ->(_path) { { "billers" => [] } }, &)
  end
end
