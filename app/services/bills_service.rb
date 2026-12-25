# Bill payments + mobile top-ups through the partner bank's biller aggregator
# (simulated in banksim: GET /v1/billers, POST /v1/bills/inquiry). Payment is a
# bank payout to the biller: Dr wallet / Cr payouts:in_flight, then the bank callback.
# The bank reference is the receipt number.
module BillsService
  Error = Class.new(StandardError)
  module_function

  def billers
    Rails.cache.fetch("banksim:billers", expires_in: 10.minutes) { BankClient.get("/v1/billers").fetch("billers") }
  rescue BankClient::Error
    []
  end

  def biller(code) = billers.find { |b| b["code"] == code.to_s } || raise(Error, "unknown biller")

  def inquiry!(biller_code:, consumer_number:)
    b = biller(biller_code)
    raise Error, "enter the #{b['category'] == 'mobile' ? 'mobile number' : 'consumer / reference number'}" unless consumer_number.to_s.match?(/\A[0-9A-Z-]{6,24}\z/i)
    res = BankClient.post("/v1/bills/inquiry", { biller: b["code"], consumer: consumer_number }, idempotency_key: "inq-#{SecureRandom.uuid}")
    raise Error, res["error"] || "bill not found" unless res["found"]
    res.merge("biller" => b)
  rescue BankClient::Error => e
    raise Error, "biller is not reachable (#{e.message[0, 60]})"
  end

  def pay!(user:, mode:, biller_code:, consumer_number:, amount_minor:, customer_name: nil)
    b = biller(biller_code)
    amount = MinorUnits.parse!(amount_minor)
    raise Error, "complete KYC to pay bills" if user.kyc_tier.zero?
    raise Error, "your account is frozen" if user.frozen_account?
    raise Error, "amount must be between Rs 10 and Rs 100,000" unless amount.between?(10_00, 100_000_00)
    bp = BillPayment.transaction(requires_new: true) do
      bp = BillPayment.create!(user:, mode:, biller_code: b["code"], biller_name: b["name"], category: b["category"],
                               consumer_number: consumer_number.to_s.upcase, customer_name:, amount_minor: amount)
      bt = BankingService.start_payout!(source: user.wallet(mode), amount_minor: amount, iban: "BILL-#{b['code']}-#{consumer_number}", mode:, user:)
      bt.update!(kind: "bill", rail: "biller")
      bp.update!(bank_transfer: bt)
      bp
    end
    BudgetService.check!(user:, mode:, category: "bills")
    bp
  rescue BankingService::Error => e
    raise Error, e.message
  end
end
