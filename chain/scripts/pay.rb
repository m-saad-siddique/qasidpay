# Make N sandbox payments to Chai Corner (instant settlement) through the real service path.
#   N=5 bin/rails runner chain/scripts/pay.rb
# Payments rotate over several sandbox customers so repeated drills stay under the per-customer
# velocity/risk rules ("Do not honor"). Each test wallet is topped up with a balanced Ledger.post!
# from the test trust account when it runs low (sandbox only; live mode is never touched).
n = Integer(ENV.fetch("N", "5"))
m = Merchant.find_by!(name: "Chai Corner")
customers = [User.find_by!(email_address: "ayesha@qasidpay.test")] +
            User.where("email_address LIKE 'bench%@bench.test'").order(:id).limit(49).to_a
trust = Account.system!("bank:trust", "test")
pick = customers.shuffle.cycle
ids = n.times.map do |i|
  c = pick.next
  w = c.wallet("test")
  if w.reload.balance_minor < 1_000_00
    Ledger.post!(kind: "topup", mode: "test", reference: "chain-drill-fund:#{c.id}:#{Time.current.to_f}",
                 lines: [Ledger.debit(trust, 10_000_00), Ledger.credit(w, 10_000_00)])
  end
  pi, _ = PaymentsService.create!(merchant: m, mode: "test", amount_minor: 150_00 + (i % 12),   # never ...13 / ...99 (sandbox decline triggers)
                                        description: "resilience #{i}")
  PaymentsService.confirm!(intent: pi, customer: c).public_id
end
puts ids.join(",")
