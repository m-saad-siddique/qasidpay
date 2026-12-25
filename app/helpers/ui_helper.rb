# W5 presentation helpers: icons, avatars, persona shells (navigation), empty states,
# charts' data tables, command palette entries. Pure view code - no queries beyond the
# associations the layout already loads (current_user.merchant, unread count).
module UiHelper
  # <svg class="i"><use href="/assets/icons-<digest>.svg#send"></svg> - one cached sprite, no CDN.
  def icon(name, cls: nil, label: nil)
    attrs = { class: ["i", cls].compact.join(" ") }
    if label then attrs[:role] = "img"; attrs[:"aria-label"] = label else attrs[:"aria-hidden"] = "true" end
    tag.svg(**attrs) { tag.use(href: "#{asset_path('icons.svg')}##{name}") }
  end

  # Deterministic hue (8 palettes) so a person/merchant always gets the same colour.
  def avatar(name, size: nil, square: false, extra: nil)
    hue = name.to_s.bytes.sum % 8
    tag.span(initials(name), class: ["av", "h#{hue}", size, ("sq" if square), extra].compact.join(" "), "aria-hidden": "true")
  end

  def icon_avatar(name, incoming: false)
    tag.span(icon(name), class: "av icon#{' in' if incoming}", "aria-hidden": "true")
  end

  def empty_state(icon_name, title, text = nil, action: nil)
    tag.div(class: "empty-state") do
      safe_join([tag.span(icon(icon_name, cls: "lg"), class: "ic"), tag.div(title, class: "t"), (tag.p(text) if text), action].compact)
    end
  end

  def page_header(title, sub = nil, back: nil, &actions)
    content_for(:heading, title)
    tag.div(class: "page-head") do
      left = tag.div do
        safe_join([(link_to(safe_join([icon("chevron-left", cls: "sm"), back[0]]), back[1], class: "back") if back),
                   tag.h1(title), (tag.p(sub, class: "sub") if sub)].compact)
      end
      safe_join([left, (tag.div(capture(&actions), class: "head-actions") if actions)].compact)
    end
  end

  # Signed money for lists: "+ Rs 1,200.00" green for incoming.
  def money(minor, incoming: nil)
    cls = incoming.nil? ? "amt" : "amt #{incoming ? 'in' : 'out'}"
    tag.span(incoming.nil? ? rs(minor) : rs(incoming ? minor.abs : -minor.abs, sign: true), class: cls)
  end

  # Days for activity grouping
  def day_label(date)
    return "Today" if date == Date.current
    return "Yesterday" if date == Date.current - 1
    l(date, format: (date.year == Date.current.year ? "%a, %-d %b" : "%-d %b %Y"))
  end

  # Theme pinned by the toggle (cookie, so the first paint is already right - no flash).
  def ui_theme = cookies[:theme].presence_in(%w[light dark])

  def flash_icon(type) = { "notice" => "check", "alert" => "alert" }.fetch(type.to_s, "info")

  # Activity row visual: a person/merchant gets initials, system flows get an icon.
  KIND_ICONS = { "topup" => "bank", "withdrawal" => "upload", "raast" => "bank", "bill" => "bolt", "atm_withdrawal" => "cash",
                 "credit_draw" => "clock", "credit_repay" => "clock", "fx" => "exchange", "pot_roundup" => "pot",
                 "dispute_hold" => "flag", "dispute_won" => "flag", "dispute_lost" => "flag", "card_hold" => "card",
                 "card_capture" => "card", "card_release" => "card", "payout_start" => "upload", "payout_complete" => "upload",
                 "payout_reversal" => "refresh", "refund" => "refresh", "adjustment_reversal" => "refresh" }.freeze

  def activity_visual(posting, label)
    kind = posting.journal_entry.kind.to_s
    incoming = posting.direction == "credit"
    if (icn = KIND_ICONS[kind] || (kind.start_with?("pot") && "pot") || (kind.start_with?("fx") && "exchange") || (kind.start_with?("card") && "card"))
      icon_avatar(icn, incoming:)
    elsif (who = label.to_s[/\b(?:to|from|at)\s+(.+)\z/i, 1])
      avatar(who.sub(/\A@/, ""), square: kind.start_with?("payment"))
    else
      icon_avatar(incoming ? "receive" : "send", incoming:)
    end
  end

  CATEGORY_ICONS = { "groceries" => "store", "dining" => "store", "transport" => "send", "shopping" => "card", "bills" => "bolt",
                     "entertainment" => "sparkles", "health" => "shield", "travel" => "globe", "cash" => "cash", "transfers" => "users", "other" => "more" }.freeze
  def category_icon(key) = CATEGORY_ICONS.fetch(key.to_s, "more")

  # Visually-hidden data table that backs every chart (screen readers, no-JS, copy/paste).
  def chart_table(caption, rows, value_label: "Amount")
    tag.table do
      tag.caption(caption) + tag.thead(tag.tr(tag.th("Label") + tag.th(value_label))) +
        tag.tbody(safe_join(rows.map { |l, v| tag.tr(tag.td(l) + tag.td(v)) }))
    end
  end

  # ---- persona shells ------------------------------------------------------------
  # Which shell a page belongs to. Customer = the wallet app; merchant = dashboard; ops = console.
  def ui_area
    @ui_area ||= begin
      path = controller_path
      if path.start_with?("ops/") then :ops
      elsif path.start_with?("biz/") && path != "biz/onboardings" then :merchant
      elsif path == "pages" && action_name == "docs" && current_user&.merchant then :merchant
      else :customer
      end
    end
  end

  def ui_areas
    a = [[:customer, "Personal", wallet_path]]
    a << [:merchant, "Business", biz_dashboard_path] if current_user&.merchant
    a << [:ops, "Ops", ops_console_path] if current_user&.ops?
    a
  end

  # [label, icon, path, controller prefixes that light this item up]
  NAV = {
    customer: [
      ["Home", "home", :wallet_path, %w[wallets]],
      ["Pay", "send", :pay_hub_path, %w[hubs#pay transfers quick_pays scans receives payment_requests beneficiaries bills split_bills scheduled_transfers topups withdrawals merchant_qrs]],
      ["Cards", "card", :card_path, %w[cards card_controls]],
      ["Activity", "activity", :activity_path, %w[activities notifications]],
      ["Insights", "insights", :insights_path, %w[insights budgets]],
      ["More", "grid", :more_path, %w[hubs#more pots currencies credits my_subscriptions kyc security styleguides pages#docs biz/onboardings]]
    ],
    merchant: [
      ["Overview", "home", :biz_dashboard_path, %w[biz/dashboards]],
      ["Counter", "pos", :biz_pos_path, %w[biz/pos]],
      ["Get paid", "link", :biz_payment_links_path, %w[biz/payment_links biz/invoices biz/plans biz/subscriptions biz/test_clocks]],
      ["Balance", "wallet", :biz_payouts_path, %w[biz/payouts]],
      ["Disputes", "flag", :biz_disputes_path, %w[biz/disputes]],
      ["Marketplace", "connect", :biz_connected_accounts_path, %w[biz/connected_accounts]],
      ["Developers", "code", :biz_api_keys_path, %w[biz/api_keys biz/webhooks pages#docs]]
    ],
    ops: [
      ["Overview", "gauge", :ops_console_path, %w[ops/consoles ops/risk_heatmaps]],
      ["Risk & KYC", "risk", :ops_risk_cases_path, %w[ops/risk_cases ops/kyc_applications ops/disputes]],
      ["Ledger & Chain", "ledger", :ops_ledger_path, %w[ops/ledgers ops/chain]],
      ["Approvals", "approvals", :ops_approvals_path, %w[ops/approvals]],
      ["Audit log", "audit", :ops_audit_path, %w[ops/audits]]
    ]
  }.freeze

  # Mobile bottom bar: 4 + More (customer gets a raised Pay/Scan button in the middle).
  TABBAR = {
    customer: [["Home", "home", :wallet_path], ["Cards", "card", :card_path], ["Pay", "scan", :pay_hub_path, :fab], ["Activity", "activity", :activity_path], ["More", "grid", :more_path]],
    merchant: [["Overview", "home", :biz_dashboard_path], ["Get paid", "link", :biz_payment_links_path], ["Counter", "pos", :biz_pos_path, :fab], ["Balance", "wallet", :biz_payouts_path], ["More", "grid", :more_path]],
    ops: [["Overview", "gauge", :ops_console_path], ["Risk", "risk", :ops_risk_cases_path], ["Approve", "approvals", :ops_approvals_path], ["Ledger", "ledger", :ops_ledger_path], ["More", "grid", :more_path]]
  }.freeze

  def nav_active?(prefixes)
    here = controller_path
    prefixes.any? { |p| p.include?("#") ? "#{here}##{action_name}" == p : (here == p || here.start_with?("#{p}/")) }
  end

  def nav_items(area = ui_area) = NAV.fetch(area)

  def nav_item(label, icon_name, path_helper, prefixes)
    on = nav_active?(prefixes)
    link_to safe_join([icon(icon_name), tag.span(label)]), public_send(path_helper), class: ["nav", ("on" if on)].compact.join(" "), "aria-current": (on ? "page" : nil)
  end

  def tab_items(area = ui_area)
    TABBAR.fetch(area).map do |label, icn, helper, fab|
      prefixes = NAV.fetch(area).find { _1[2] == helper }&.last || []
      on = nav_active?(prefixes)
      inner = fab ? safe_join([tag.span(icon(icn), class: "fi"), tag.span(label)]) : safe_join([icon(icn), tag.span(label)])
      link_to inner, public_send(helper), class: [("fab" if fab), ("on" if on)].compact.join(" "), "aria-current": (on ? "page" : nil)
    end
  end

  # Sub-navigation for grouped sections ("Get paid" -> links / invoices / plans ...).
  def subnav(items)
    tag.nav(class: "tabs", "aria-label": "Section") do
      safe_join(items.compact.map do |label, path, icn|
        on = current_page?(path)
        link_to safe_join([(icon(icn, cls: "sm") if icn), label].compact), path, class: ["tab", ("on" if on)].compact.join(" "), "aria-current": (on ? "page" : nil)
      end)
    end
  end

  def get_paid_tabs
    subnav([["Payment links", biz_payment_links_path, "link"], ["Invoices", biz_invoices_path, "receipt"], ["Plans", biz_plans_path, "repeat"],
            ["Subscriptions", biz_subscriptions_path, "users"], (["Test clocks", biz_test_clocks_path, "clock"] if current_mode == "test")])
  end

  def developer_tabs
    subnav([["API keys", biz_api_keys_path, "key"], ["Webhooks", biz_webhooks_path, "webhook"], ["Docs", docs_path, "code"]])
  end

  def risk_tabs
    subnav([["Risk cases", ops_risk_cases_path, "risk"], ["KYC queue", ops_kyc_applications_path, "id"], ["Disputes", ops_disputes_path, "flag"]])
  end

  def ledger_tabs
    subnav([["Ledger", ops_ledger_path, "ledger"], ["QasidChain", ops_chain_path, "blocks"]])
  end

  # ---- command palette -------------------------------------------------------------
  # Static entries (pages + actions); free text like "send 500 to @bilal" is parsed in
  # palette_controller.js into the same safe GET pages with the fields pre-filled.
  def palette_commands
    cmds = []
    add = ->(group, label, icn, url, hint = nil, keywords = nil) { cmds << { g: group, l: label, i: icn, u: url, h: hint, k: keywords } }
    add.("Actions", "Send money", "send", new_transfer_path, "to a @handle, email or mobile", "pay transfer")
    add.("Actions", "Scan a QR to pay", "scan", scan_path, nil, "camera qr")
    add.("Actions", "Receive / show my QR", "qr", receive_path, nil, "get paid")
    add.("Actions", "Request money", "receive", new_payment_request_path, nil, "ask")
    add.("Actions", "Add money", "plus", new_topup_path, "from your bank", "top up deposit")
    add.("Actions", "Withdraw to bank", "upload", new_withdrawal_path, nil, "cash out")
    add.("Actions", "Pay a bill or top up a phone", "bolt", bills_path, nil, "electricity gas mobile")
    add.("Actions", "Split a bill", "split", new_split_bill_path, nil, "friends")
    add.("Actions", "Freeze / unfreeze card", "snowflake", card_path(anchor: "freeze"), nil, "lock card block")
    add.("Actions", "Convert currency", "exchange", currencies_path, nil, "fx usd aed gbp eur sar")
    [["Home", "home", wallet_path], ["Pay", "send", pay_hub_path], ["Cards", "card", card_path], ["Activity", "activity", activity_path],
     ["Insights & budgets", "insights", insights_path], ["Savings pots", "pot", pots_path], ["Currencies", "globe", currencies_path],
     ["Pay later", "clock", credit_path], ["Bank transfers (Raast)", "bank", beneficiaries_path], ["Scheduled payments", "calendar", scheduled_transfers_path],
     ["Subscriptions & mandates", "repeat", my_subscriptions_path], ["Verify identity (KYC)", "id", kyc_path], ["Security & devices", "shield", security_path],
     ["Notifications", "bell", notifications_path], ["Developer docs", "code", docs_path], ["QasidChain explorer", "blocks", chain_path],
     ["Design system", "palette", styleguide_path]].each { |l, i, u| add.("Personal", l, i, u) }
    if current_user.merchant
      add.("Actions", "Charge at the counter", "pos", biz_pos_path, "type an amount, customer scans", "pos sale")
      add.("Actions", "Create a payment link", "link", biz_payment_links_path, nil, "pay link share")
      add.("Actions", "Send an invoice", "receipt", biz_invoices_path, nil, "bill customer")
      add.("Actions", "Pay out balance", "wallet", biz_payouts_path, nil, "payout settle")
      [["Business overview", "home", biz_dashboard_path], ["Payment links", "link", biz_payment_links_path], ["Invoices", "receipt", biz_invoices_path],
       ["Plans", "repeat", biz_plans_path], ["Subscriptions", "users", biz_subscriptions_path], ["Disputes", "flag", biz_disputes_path],
       ["Marketplace sellers", "connect", biz_connected_accounts_path], ["API keys", "key", biz_api_keys_path], ["Webhooks", "webhook", biz_webhooks_path]].each { |l, i, u| add.("Business", l, i, u) }
    else
      add.("Business", "Start accepting payments", "store", new_biz_onboarding_path)
    end
    if current_user.ops?
      [["Ops overview", "gauge", ops_console_path], ["Risk cases", "risk", ops_risk_cases_path], ["KYC queue", "id", ops_kyc_applications_path],
       ["Network disputes", "flag", ops_disputes_path], ["Ledger explorer", "ledger", ops_ledger_path], ["QasidChain (ops)", "blocks", ops_chain_path],
       ["Approvals (four eyes)", "approvals", ops_approvals_path], ["Audit log", "audit", ops_audit_path]].each { |l, i, u| add.("Operations", l, i, u) }
    end
    cmds
  end

  def palette_context
    { merchant: current_user.merchant.present?, ops: current_user.ops?, mode: current_mode,
      urls: { send: new_transfer_path, request: new_payment_request_path, pos: biz_pos_path, links: biz_payment_links_path, card: card_path,
              fx: currencies_path, topup: new_topup_path, withdraw: new_withdrawal_path, pay: pay_hub_path } }
  end
end
