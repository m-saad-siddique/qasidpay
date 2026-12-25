class BankPayoutJob < ApplicationJob
  queue_as :payments
  # Enqueue only once the payout row has committed (settlement runs inside a bigger
  # transaction; the queue lives in another database and would otherwise race it).
  self.enqueue_after_transaction_commit = true
  retry_on BankClient::Error, wait: :polynomially_longer, attempts: 8
  # W8 layers: never send while the book is frozen, the merchant's breaker is open or the transfer
  # waits for a second approver - the job (holding the IBAN, which we store only masked) retries.
  retry_on MoneyOutFreeze::Frozen, MerchantBreaker::Open, DualControl::Held, wait: 1.minute, attempts: :unlimited

  def perform(bank_transfer_id, iban)
    bt = BankTransfer.find(bank_transfer_id)
    raise DualControl::Held, bt.public_id if bt.status == "awaiting_approval"
    return unless bt.status == "pending" && bt.external_ref.nil?
    if LayersSchema.ready?
      MoneyOutFreeze.check!(bt.mode)
      MerchantBreaker.check_payout!(bt.merchant, bt.mode)
    end
    bt.increment!(:attempts)
    # Same Idempotency-Key on every retry -> the bank creates the payout once.
    res = BankClient.post("/v1/payouts", { reference: bt.public_id, amount: bt.amount_minor, iban:, mode: bt.mode },
                          idempotency_key: bt.public_id)
    bt.update!(external_ref: res.fetch("external_ref"))
  end
end
