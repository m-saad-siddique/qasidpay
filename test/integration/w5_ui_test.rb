require "test_helper"

# W5 UI: persona shells, strict-CSP-clean markup, theme cookie, new hub pages.
# (Pixel-level checks live in docs/evidence/W5-*; this guards the structure.)
class W5UiTest < ActionDispatch::IntegrationTest
  include Factory

  setup do
    @customer = user("Ui Customer").tap { fund(_1, 20_000_00) }
    @friend = user("Ui Friend")
    TransfersService.send_money!(sender: @customer, recipient_handle: @friend.email_address, amount_minor: 1_500_00, note: "ui")
    @merchant = Factory.merchant(fee_bps: 100).tap { _1.user.update!(password: "correct horse battery") }
    @ops = user("Ui Ops").tap { _1.update!(role: "ops") }
  end

  def sign_in(u) = post(session_path, params: { email_address: u.email_address, password: "correct horse battery" })

  def assert_csp_clean
    assert_select "[style]", 0, "no inline style attributes (strict CSP)"
    assert_select "script:not([src]):not([type='importmap']):not([type='module'])", 0, "no inline scripts"
  end

  test "customer shell: slim sidebar, bottom tab bar, palette, no inline styles" do
    sign_in(@customer)
    get wallet_path
    assert_response :success
    assert_select "body.area-customer"
    assert_select ".side nav .nav", count: 6          # Home Pay Cards Activity Insights More (<= 7)
    assert_select ".side .nav.on[aria-current=page]", text: "Home"
    assert_select ".tabbar a", count: 5
    assert_select ".tabbar a.fab", text: /Pay/
    assert_select "dialog.palette [role=combobox]"
    assert_select "[data-controller~=palette][data-palette-commands-value]"
    assert_select "turbo-frame#live-balance[data-live-refresh]"
    assert_select "turbo-frame#spend-summary[loading=lazy]"
    assert_select ".area-switch", 0, "a customer without a business sees no workspace switch"
    assert_csp_clean
  end

  test "merchant and ops get their own shells with <= 7 primary items" do
    sign_in(@merchant.user)
    get biz_dashboard_path
    assert_select "body.area-merchant"
    assert_select ".side nav.stack .nav", count: 7
    assert_select ".area-switch a", count: 2
    assert_select ".chart-box[data-chart-kind-value=area] table"   # chart + data table for AT
    assert_csp_clean
    get biz_invoices_path
    assert_select "nav.tabs .tab.on", text: /Invoices/

    sign_in(@ops)
    get ops_console_path
    assert_select "body.area-ops"
    assert_select ".side nav.stack .nav", count: 5
    assert_select "turbo-frame#risk-heatmap[src='#{ops_risk_heatmap_path}']"
    get ops_risk_heatmap_path, headers: { "Turbo-Frame" => "risk-heatmap" }
    assert_response :success
    assert_select "turbo-frame#risk-heatmap .chart-box.heat table tbody tr", count: 7
  end

  test "the heat-map is ops-only" do
    sign_in(@customer)
    get ops_risk_heatmap_path
    assert_redirected_to wallet_path
  end

  test "theme cookie pins the theme on the first paint" do
    sign_in(@customer)
    cookies[:theme] = "dark"
    get wallet_path
    assert_select "html[data-theme=dark]"
    cookies[:theme] = "<script>"
    get wallet_path
    assert_select "html[data-theme]", 0, "only light/dark are accepted"
  end

  test "pay hub, more, activity (filter + paging) and styleguide render" do
    sign_in(@customer)
    get pay_hub_path
    assert_select ".quick .qa", 4
    assert_select ".person", minimum: 2
    get more_path
    assert_select ".tiles .tile", minimum: 8
    get activity_path(filter: "in")
    assert_response :success
    assert_select ".amt.out", 0
    get activity_path(filter: "out")
    assert_select ".amt.out", minimum: 1
    get styleguide_path
    assert_response :success
    assert_select ".sg-icons div", minimum: 60
    assert_csp_clean
  end

  test "home frames: other currencies and spending summary come from their own pages" do
    sign_in(@customer)
    get currencies_path, headers: { "Turbo-Frame" => "fx-slides" }
    assert_select "turbo-frame#fx-slides .slide", minimum: 1
    get insights_path, headers: { "Turbo-Frame" => "spend-summary" }
    assert_select "turbo-frame#spend-summary"
  end

  test "money forms keep their contract: idempotency key, amount field, step-up wiring" do
    sign_in(@customer)
    get new_transfer_path(to: "@#{@friend.handle}", amount: "500")
    assert_select "form[action='#{transfers_path}'] input[name=idempotency_key]"
    assert_select "input#amount[name=amount][value='500']"
    assert_select "input[name=recipient][value='@#{@friend.handle}']"
    assert_select "form[data-controller~=webauthn][data-controller~=hold]"
    assert_select "label[for=amount]"
    assert_csp_clean
  end
end
