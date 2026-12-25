# W4 demo data (sandbox book only), through the real services. Idempotent: every
# step checks whether its demo object already exists, so running it again is a no-op.
#   docker compose exec web bin/rails runner db/seeds/w4_demo.rb
M = "test"
ayesha = User.find_by!(email_address: "ayesha@qasidpay.test")
bilal  = User.find_by!(email_address: "bilal@qasidpay.test")
shop   = Merchant.find_by!(name: "Chai Corner")
def step(name)
  print "#{name}… "
  yield
  puts "ok"
rescue StandardError => e   # a demo step must not stop the others (e.g. banksim down)
  puts "skipped: #{e.class}: #{e.message[0, 80]}"
end

step("payment links") do
  shop.payment_links.find_or_create_by!(mode: M, description: "Chai party (any amount)")
  shop.payment_links.find_or_create_by!(mode: M, description: "Karak chai box", amount_minor: 1_200_00, max_uses: 1)
end

step("manual-capture order") do
  next if shop.payment_intents.exists?(mode: M, description: "Catering deposit (auth only)")
  pi, = PaymentsService.create!(merchant: shop, mode: M, amount_minor: 3_000_00, description: "Catering deposit (auth only)", capture_method: "manual")
  PaymentsService.confirm!(intent: pi, customer: ayesha)
end

step("dispute") do
  next if shop.disputes.exists?(mode: M)
  pi = shop.payment_intents.where(mode: M, status: "succeeded", customer: bilal).order(:id).first or next
  DisputesService.open!(intent: pi, reason: "product_not_received", note: "Order never arrived")
end

step("marketplace seller + destination charge") do
  seller = shop.connected_accounts.find_by(name: "Rooh Afza Stall") || ConnectService.create_account!(platform: shop, name: "Rooh Afza Stall", mode: M)
  next if PaymentIntent.exists?(mode: M, transfer_destination: seller)
  pi, = PaymentsService.create!(merchant: shop, mode: M, amount_minor: 1_500_00, description: "Marketplace order", destination: seller, application_fee_minor: 100_00)
  PaymentsService.confirm!(intent: pi, customer: ayesha)
end

step("plan + subscription on a test clock") do
  plan = shop.plans.find_or_create_by!(mode: M, name: "Chai Club") { _1.amount_minor = 999_00 }
  next if Subscription.exists?(plan:, user: ayesha)
  clock = shop.test_clocks.create!(name: "Demo clock", frozen_time: Time.current)
  mandate = SubscriptionsService.consent!(user: ayesha, merchant: shop, mode: M, max_amount_minor: plan.amount_minor)
  SubscriptionsService.subscribe!(plan:, user: ayesha, mandate:, test_clock: clock)
end

step("invoice") do
  next if shop.invoices.exists?(mode: M, subscription_id: nil)
  InvoicesService.create!(merchant: shop, mode: M, items: [{ "description" => "Office chai, December", "amount" => 18_500_00 }],
                          due_date: Date.current + 10, customer_handle: bilal.email_address, memo: "Thank you!")
end

step("FX: Ayesha holds dollars") do
  next if FxQuote.exists?(user: ayesha, mode: M, status: "used")
  FxService.execute!(quote: FxService.quote!(user: ayesha, mode: M, sell_currency: "PKR", buy_currency: "USD", sell_minor: 14_000_00), user: ayesha)
end

step("savings pot") do
  pot = ayesha.pots.find_by(mode: M, name: "Hajj fund") || PotsService.create!(user: ayesha, mode: M, name: "Hajj fund", goal_minor: 500_000_00, round_up: true)
  begin
    PotsService.deposit!(pot:, amount_minor: 5_000_00, key: "demo")
  rescue Ledger::DuplicateReference
    nil   # already deposited on an earlier run
  end
end

step("budget") { ayesha.budgets.find_or_create_by!(mode: M, category: "dining") { _1.limit_minor = 5_000_00 } }

step("split bill") do
  next if SplitBill.exists?(creator: ayesha, mode: M)
  SplitBillsService.create!(creator: ayesha, mode: M, total_minor: 4_800_00, handles: [bilal.email_address], note: "Dinner at Monal")
end

step("standing order") do
  next if bilal.scheduled_transfers.exists?(mode: M)
  ScheduledTransfersService.create!(user: bilal, mode: M, amount_minor: 2_000_00, frequency: "monthly", start_on: Date.current + 1,
                                    recipient_handle: ayesha.email_address, note: "Rent share")
end

step("cards") do
  next if ayesha.cards.where(mode: M, kind: "single_use").exists?
  Card.issue!(ayesha, M) unless ayesha.cards.where(mode: M).where.not(status: "closed").exists?
  Card.issue!(ayesha, M, kind: "single_use", label: "One-off online")
  Card.issue!(ayesha, M, kind: "merchant_locked", label: "Netflix only", locked_merchant: "Netflix")
end

step("KYC application (needs banksim)") do
  next if bilal.kyc_applications.exists?
  KycService.submit!(user: bilal, params: { full_name: bilal.full_name, cnic: "35201-5555555-3", date_of_birth: "1994-03-12", address: "Gulberg, Lahore",
                                            occupation: "Engineer", source_of_funds: "salary" })
end

step("risk case") do
  next if RiskCase.exists?(user: bilal)
  RiskEngine.flag(bilal, "account_takeover", "high", :review, "demo: new device + new payee + Rs 30,000", amount_minor: 30_000_00)
end

Ledger.seal!(mode: M)
r = LedgerVerifier.call(mode: M)
puts "W4 demo seeded. verifier(test) ok=#{r.ok} #{r.problems.first(3)}"
