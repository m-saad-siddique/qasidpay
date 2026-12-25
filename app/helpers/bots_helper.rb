# W8 bots: view helpers for the anti-automation defences.
module BotsHelper
  # Proof-of-work for the guest card form on the hosted checkout (GuestCardPaymentsController).
  def guest_card_pow(intent)
    bits = BotGuard.card_pow_bits(merchant_id: intent.merchant_id)
    bits.positive? ? { challenge: ProofOfWork.issue(scope: "card:#{intent.public_id}", bits:), bits: } : nil
  end

  # The decoy API key shown in the docs example (a honeytoken: using it raises an alarm).
  def docs_example_api_key
    Honeytoken.plant_defaults! unless Honeytoken.exists?(kind: "api_key", token_digest: Honeytoken.digest(Honeytoken.docs_api_key))
    Honeytoken.docs_api_key
  rescue ActiveRecord::ActiveRecordError
    Honeytoken.docs_api_key
  end
end
