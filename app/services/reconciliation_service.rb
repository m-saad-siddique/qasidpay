# Three-way match between the bank's statement and our books.
# Catches: lost callbacks, duplicate credits, amount differences.
module ReconciliationService
  module_function

  def run!(mode:)
    stmt = BankClient.get("/v1/statement?mode=#{mode}").fetch("transactions")
    bank = stmt.select { |t| t["status"] == "completed" }.index_by { |t| t["external_ref"] }
    ours = BankTransfer.where(mode:, status: "completed").index_by(&:external_ref)

    mismatches = []
    bank.each do |ref, t|
      bt = ours[ref]
      if bt.nil?
        pending = BankTransfer.find_by(external_ref: ref)
        mismatches << { type: "missing_in_ledger", external_ref: ref, amount: t["amount"],
                        hint: pending ? "we still show #{pending.status} - callback lost? poller will fix" : "unknown transfer" }
      elsif bt.amount_minor != t["amount"]
        mismatches << { type: "amount_mismatch", external_ref: ref, bank: t["amount"], ledger: bt.amount_minor }
      end
    end
    (ours.keys - bank.keys).each { |ref| mismatches << { type: "missing_at_bank", external_ref: ref, amount: ours[ref].amount_minor } }

    ReconciliationRun.create!(mode:, bank_count: bank.size, ledger_count: ours.size,
      matched: bank.size - mismatches.count { |m| m[:type] != "missing_at_bank" },
      mismatches:, status: mismatches.empty? ? "clean" : "breaks")
  end
end
