# Spending by category, from merchant category codes (ISO 18245 MCC) on card
# authorisations and QasidPay merchant payments, plus bills and P2P sends.
module SpendingAnalytics
  CATEGORIES = {
    "groceries" => { label: "Groceries", icon: "🛒", mccs: %w[5411 5422 5441 5451 5499] },
    "dining" => { label: "Food & drink", icon: "🍛", mccs: %w[5812 5813 5814] },
    "transport" => { label: "Transport & fuel", icon: "🚕", mccs: %w[4111 4121 4131 5541 5542] },
    "shopping" => { label: "Shopping", icon: "🛍️", mccs: %w[5311 5651 5691 5732 5945 5999] },
    "bills" => { label: "Bills & top-ups", icon: "💡", mccs: %w[4814 4899 4900] },
    "entertainment" => { label: "Entertainment", icon: "🎬", mccs: %w[5815 5816 7832 7922] },
    "health" => { label: "Health", icon: "💊", mccs: %w[5912 8011 8062] },
    "travel" => { label: "Travel", icon: "✈️", mccs: %w[3000 4511 4722 7011] },
    "cash" => { label: "Cash", icon: "🏧", mccs: %w[6010 6011] },
    "transfers" => { label: "Sent to people", icon: "↗", mccs: [] },
    "other" => { label: "Other", icon: "•", mccs: [] }
  }.freeze
  MCC_INDEX = CATEGORIES.flat_map { |k, v| v[:mccs].map { [_1, k] } }.to_h.freeze

  module_function

  def category_for(mcc) = MCC_INDEX.fetch(mcc.to_s, "other")

  # { category => minor } for one calendar month.
  def monthly(user, mode, month = Date.current)
    range = month.beginning_of_month.beginning_of_day..month.end_of_month.end_of_day
    out = Hash.new(0)
    CardAuthorization.joins(:card).where(cards: { user_id: user.id, mode: }, status: "captured", payment_intent_id: nil, created_at: range)
                     .group(:mcc).sum(:captured_minor).each { |mcc, v| out[category_for(mcc)] += v.to_i }
    PaymentIntent.joins(:merchant).where(customer_id: user.id, mode:, status: %w[succeeded partially_refunded], succeeded_at: range)
                 .group("merchants.mcc").sum("payment_intents.amount_minor - payment_intents.refunded_minor").each { |mcc, v| out[category_for(mcc)] += v.to_i }
    out["bills"] += BillPayment.joins(:bank_transfer).where(user:, mode:, created_at: range).where.not(bank_transfers: { status: "failed" }).sum(:amount_minor).to_i
    out["transfers"] += Transfer.where(sender_id: user.id, mode:, status: "completed", created_at: range).sum(:amount_minor)
    out.reject { |_, v| v.zero? }.sort_by { -_2 }.to_h
  end

  # Spending (excluding P2P sends) per month: 3 grouped queries for the whole window,
  # not 4 per month. Months are cut in the app's time zone.
  def trend(user, mode, months: 6)
    first = (Date.current << (months - 1)).beginning_of_month
    range = first.beginning_of_day..Date.current.end_of_month.end_of_day
    by_month = ->(col) { Arel.sql(ActiveRecord::Base.sanitize_sql_array(["to_char(#{col} AT TIME ZONE 'UTC' AT TIME ZONE ?, 'YYYY-MM')", Time.zone.tzinfo.name])) }
    totals = Hash.new(0)
    CardAuthorization.joins(:card).where(cards: { user_id: user.id, mode: }, status: "captured", payment_intent_id: nil, created_at: range)
                     .group(by_month.("card_authorizations.created_at")).sum(:captured_minor).each { |k, v| totals[k] += v.to_i }
    PaymentIntent.where(customer_id: user.id, mode:, status: %w[succeeded partially_refunded], succeeded_at: range)
                 .group(by_month.("payment_intents.succeeded_at")).sum("payment_intents.amount_minor - payment_intents.refunded_minor").each { |k, v| totals[k] += v.to_i }
    BillPayment.joins(:bank_transfer).where(user:, mode:, created_at: range).where.not(bank_transfers: { status: "failed" })
               .group(by_month.("bill_payments.created_at")).sum(:amount_minor).each { |k, v| totals[k] += v.to_i }
    (0...months).map { |i| m = first >> i; [m.strftime("%b"), totals[m.strftime("%Y-%m")]] }
  end
end
