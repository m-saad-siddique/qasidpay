# Demo data, created through the REAL code paths (services, bank callbacks),
# never by writing balances directly. Run:  docker compose exec web bin/rails db:seed
abort "seeds already loaded" if User.exists?(email_address: "ops@qasidpay.test")
PASSWORD = ENV.fetch("SEED_PASSWORD", "sandbox-pass-2026")

ops   = User.create!(full_name: "Sara Ops", email_address: "ops@qasidpay.test", password: PASSWORD, role: "ops", kyc_tier: 2)
# second ops user: maker-checker needs two different people (W1)
User.create!(full_name: "Omar Checker", email_address: "ops2@qasidpay.test", password: PASSWORD, role: "ops", kyc_tier: 2)
ayesha = User.create!(full_name: "Ayesha Khan", email_address: "ayesha@qasidpay.test", phone: "+923001112233", password: PASSWORD, kyc_tier: 2, cnic: "35202-1234567-1")
bilal = User.create!(full_name: "Bilal Ahmed", email_address: "bilal@qasidpay.test", phone: "+923004445566", password: PASSWORD, kyc_tier: 1)
owner = User.create!(full_name: "Hamza Chai", email_address: "hamza@qasidpay.test", password: PASSWORD, role: "merchant", kyc_tier: 2, cnic: "42101-7654321-3")
shop  = Merchant.create!(user: owner, name: "Chai Corner", fee_bps: 250, settlement_iban: "PK40MEZN0000001123456702",
                       settlement_speed: "instant")   # QasidChain instant settlement (W2)
[ops, ayesha, bilal, owner].each { |u| Account::MODES.each { |m| u.wallet(m) } }
WebhookEndpoint.create!(merchant: shop, mode: "test", url: "http://banksim:4000/hooks/chai-corner")
# live endpoints must be public https (SSRF guard); the sandbox bank target is test-mode only

# 1) Money comes in through the bank (async, signed callbacks)
{ ayesha => 60_000_00, bilal => 15_000_00 }.each do |u, amt|
  %w[live test].each { |m| BankingService.request_topup!(user: u, amount_minor: amt, iban: "PK36SCBL0000001123456702", mode: m) }
end
print "waiting for bank callbacks"
30.times { break if BankTransfer.where(status: "pending").none?; print "."; sleep 1 }
puts
BankStatusPollJob.perform_now   # catch any callback the chaos bank "lost"

# 2) P2P transfers + payments
%w[live test].each do |m|
  TransfersService.send_money!(sender: ayesha, recipient_handle: bilal.email_address, amount_minor: 2_500_00, note: "Dinner 🍕", mode: m)
  TransfersService.send_money!(sender: bilal, recipient_handle: "+923001112233", amount_minor: 700_00, note: "Rickshaw", mode: m)
  [380_00, 1_250_00, 640_00, 2_100_00, 990_00].each_with_index do |amt, i|
    pi, _ = PaymentsService.create!(merchant: shop, mode: m, amount_minor: amt, description: "Order ##{1040 + i}")
    PaymentsService.confirm!(intent: pi, customer: i.even? ? ayesha : bilal)
  end
  pi, _ = PaymentsService.create!(merchant: shop, mode: m, amount_minor: 450_00, description: "Order #1050")
  PaymentsService.confirm!(intent: pi, customer: ayesha)
  PaymentsService.refund!(intent: pi, amount_minor: 150_00)
end
pi, _ = PaymentsService.create!(merchant: shop, mode: "test", amount_minor: 500_13, description: "Declined demo")
begin; PaymentsService.confirm!(intent: pi, customer: bilal); rescue PaymentsService::Error; end
PaymentsService.create!(merchant: shop, mode: "test", amount_minor: 820_00, description: "Awaiting payment")

Account::MODES.each { |m| Ledger.seal!(mode: m) }
puts "seeded. login password for all demo users: #{PASSWORD}"
puts LedgerVerifier.call(mode: "live").to_h.slice(:ok, :checks, :stats)
load Rails.root.join("db/seeds/w4_demo.rb") if ENV["W4_DEMO"] != "0"   # W4 sandbox demo (idempotent)
