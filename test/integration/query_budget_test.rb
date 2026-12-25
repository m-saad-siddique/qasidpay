require "test_helper"

# W3 performance guard: N+1 detection + query budgets for the key pages.
#
# Each page is loaded twice, with a little data and then with a lot more. The number
# of SQL queries must NOT grow with the data (that is what an N+1 looks like), and it
# must stay within the page's budget. Budgets are today's measured count + a small
# margin: raise one only with a reason in the commit message.
class QueryBudgetTest < ActionDispatch::IntegrationTest
  BUDGETS = {   # measured by W3 on 2026-12-19, +2 margin
    wallet: 17, biz_dashboard: 15, ops_console: 16, ops_ledger: 10, statement: 7, api_transfer: 22,
    # W4 pages (measured 2026-12-19, +2 margin)
    biz_payment_links: 7, biz_disputes: 8, biz_invoices: 7, biz_subscriptions: 10, ops_risk_cases: 9, ops_kyc: 8,
    insights: 14, notifications: 7, my_subscriptions: 9, connected_accounts: 11,
    # W5 pages (measured 2026-12-19, +2 margin)
    activity: 9, pay_hub: 9, more: 6, ops_risk_heatmap: 7
  }.freeze

  setup do
    @customer = user("Query Customer")
    fund(@customer, 50_000_00)
    @friend = user("Query Friend")
    @merchant = Factory.merchant(fee_bps: 100)
    @ops = user("Query Ops").tap { _1.update!(role: "ops") }
  end

  def queries
    ActiveRecord::Base.connection.clear_query_cache   # tests pin one connection: start each count cold
    n = 0
    sub = ActiveSupport::Notifications.subscribe("sql.active_record") do |*, p|
      n += 1 unless p[:name] == "SCHEMA" || p[:cached] || p[:sql].match?(/\A\s*(BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)/)
    end
    yield
    n
  ensure
    ActiveSupport::Notifications.unsubscribe(sub)
  end

  def sign_in(u) = post(session_path, params: { email_address: u.email_address, password: "correct horse battery" })

  def more_activity!(n)
    n.times do |i|
      TransfersService.send_money!(sender: @customer, recipient_handle: @friend.email_address, amount_minor: 100_00 + i, note: "q#{i}") rescue nil
      pi, _ = PaymentsService.create!(merchant: @merchant, mode: "live", amount_minor: 1_000_00 + i)
      PaymentsService.confirm!(intent: pi, customer: @friend.tap { fund(_1, 2_000_00) })
    end
  end

  def assert_flat(page, path, as:, grow: method(:more_activity!), &check)
    sign_in(as)
    get path                                           # warm-up (first-request caches)
    first = queries { get path }
    check ? check.call : assert_response(:success)
    grow.call(8)
    Rails.cache.clear
    second = queries { get path }
    assert_response :success
    assert_equal first, second, "#{page}: #{second - first} more queries after adding rows -> N+1"
    assert_operator second, :<=, BUDGETS.fetch(page), "#{page}: #{second} queries > budget #{BUDGETS[page]}"
    Rails.logger.info("[query-budget] #{page}=#{second}")
    second
  end

  test "wallet home has no N+1 and stays within budget" do
    more_activity!(2)
    assert_flat(:wallet, wallet_path, as: @customer)
  end

  test "merchant dashboard has no N+1 and stays within budget" do
    @merchant.user.update!(password: "correct horse battery")
    more_activity!(2)
    assert_flat(:biz_dashboard, biz_dashboard_path, as: @merchant.user)
  end

  test "ops console and ledger explorer have no N+1" do
    more_activity!(2)
    assert_flat(:ops_console, ops_console_path, as: @ops)
    assert_flat(:ops_ledger, ops_ledger_path, as: @ops)
  end

  test "statement download is one query for the rows, whatever their number" do
    more_activity!(2)
    assert_flat(:statement, statement_path(format: :csv), as: @customer)
  end

  test "API transfer (the hottest request) stays within its query budget" do
    token = @customer.sessions.create!(ip_address: "t", user_agent: "t", last_seen_at: Time.current).signed_id(purpose: :api, expires_in: 1.hour)
    post_transfer = -> { post api_v1_transfers_path, params: { to: @friend.email_address, amount: "15000" },
                                                     headers: { "Authorization" => "Bearer #{token}", "Idempotency-Key" => SecureRandom.hex(12) } }
    post_transfer.call
    n = queries { post_transfer.call }
    assert_response :created
    Rails.logger.info("[query-budget] api_transfer=#{n}")
    assert_operator n, :<=, BUDGETS[:api_transfer], "transfer: #{n} queries > budget"
  end

  # ---- W4 pages: grow the W4 tables, not just payments ----
  def w4_activity!(n)
    plan = @merchant.plans.find_or_create_by!(mode: "live", name: "Q plan") { _1.amount_minor = 100_00 }
    seller = @merchant.connected_accounts.first || ConnectService.create_account!(platform: @merchant, name: "Q seller", mode: "live")
    n.times do |i|
      @merchant.payment_links.create!(mode: "live", description: "q#{i}", amount_minor: 100_00 + i)
      payer = user("Q payer #{SecureRandom.hex(2)}").tap { fund(_1, 5_000_00) }
      pi, = PaymentsService.create!(merchant: @merchant, mode: "live", amount_minor: 1_000_00 + i, destination: seller)
      PaymentsService.confirm!(intent: pi, customer: payer)
      DisputesService.open!(intent: pi.reload, reason: "general")
      InvoicesService.create!(merchant: @merchant, mode: "live", items: [{ "description" => "q", "amount" => 500_00 }], due_date: Date.current + 5, customer_handle: payer.email_address)
      mandate = SubscriptionsService.consent!(user: payer, merchant: @merchant, mode: "live", max_amount_minor: 100_00)
      SubscriptionsService.subscribe!(plan:, user: payer, mandate:)
      RiskEngine.flag(payer, "account_takeover", "high", :review, "q")
      KycApplication.create!(user: payer, target_tier: 2, full_name: payer.full_name, cnic: "35202-12345#{format('%02d', i)}-1", date_of_birth: "1990-01-01", status: "pending_review")
      Notification.notify!(@customer, "payment", "q#{i}")
      m2 = SubscriptionsService.consent!(user: @customer, merchant: Factory.merchant, mode: "live", max_amount_minor: 100_00)
      @customer.mandates.reload
      m2
    end
  end

  test "W4 merchant pages have no N+1" do
    @merchant.user.update!(password: "correct horse battery")
    w4_activity!(2)
    grow = method(:w4_activity!)
    { biz_payment_links: biz_payment_links_path, biz_disputes: biz_disputes_path, biz_invoices: biz_invoices_path,
      biz_subscriptions: biz_subscriptions_path, connected_accounts: biz_connected_accounts_path }.each do |page, path|
      assert_flat(page, path, as: @merchant.user, grow:)
    end
  end

  test "W4 ops + wallet pages have no N+1" do
    w4_activity!(2)
    grow = method(:w4_activity!)
    assert_flat(:ops_risk_cases, ops_risk_cases_path, as: @ops, grow:)
    assert_flat(:ops_kyc, ops_kyc_applications_path, as: @ops, grow:)
    { insights: insights_path, notifications: notifications_path, my_subscriptions: my_subscriptions_path }.each do |page, path|
      assert_flat(page, path, as: @customer, grow:)
    end
  end

  # ---- W5: new navigation hubs, activity feed, ops heat-map (lazy frame) ----
  test "W5 hub, activity and heat-map pages have no N+1" do
    more_activity!(2)
    { activity: activity_path, pay_hub: pay_hub_path, more: more_path }.each do |page, path|
      assert_flat(page, path, as: @customer)
    end
    RiskEngine.flag(@friend, "velocity", "high", :review, "q")
    assert_flat(:ops_risk_heatmap, ops_risk_heatmap_path, as: @ops, grow: ->(n) { n.times { RiskEngine.flag(@friend, "velocity", "high", :review, "q") } })
  end
end
