# W6: a sandbox (test-mode) wallet with N postings for the statement-export benchmark.
# Idempotent: tops up only the missing count. Real Ledger.post! entries (Dr bank:trust / Cr wallet),
# 500 per transaction.   N=155646 bin/rails runner script/perf/statement_fixture.rb
n = Integer(ENV.fetch("N", "155646"))
u = User.find_or_create_by!(email_address: "statement-bench@qasidpay.test") do |x|
  x.full_name = "Statement Bench"; x.password = ENV.fetch("SEED_PASSWORD", "sandbox-pass-2026"); x.kyc_tier = 2
end
w = u.wallet("test")
trust = Account.system!("bank:trust", "test")
have = w.postings.count
puts "have #{have}, want #{n}"
(have...n).each_slice(500) do |slice|
  JournalEntry.transaction do
    slice.each do |i|
      Ledger.post!(kind: "topup", mode: "test", reference: "w6:stmt:#{u.id}:#{i}", description: (i % 97).zero? ? "=SUM(A1) bench #{i}" : "Bench top-up #{i}",
                   lines: [Ledger.debit(trust, 1_00 + i % 900), Ledger.credit(w, 1_00 + i % 900)])
    end
  end
  print "." if (slice.first / 500) % 20 == 0
end
puts "\nnow #{w.postings.count} postings, balance #{w.reload.balance_minor}"
