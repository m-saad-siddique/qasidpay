# Never write secrets / PII into logs.
Rails.application.config.filter_parameters += [
  :passw, :email, :secret, :token, :_key, :crypt, :salt, :certificate, :otp, :ssn, :cvv, :cvc,
  :cnic, :iban, :phone, :totp, :code, :client_secret, :authorization,
  :pan, :credential, :signature, :attestation,  # card numbers; WebAuthn assertions
  :raast_alias, :date_of_birth, :address, :father_name, :consumer,  # W4: KYC + payee + biller identifiers
  :query_name,   # W8: name screened against the sanctions list
  :number, :exp_month, :exp_year, :pow_nonce, :bh,   # W8 bots: guest card number + expiry, PoW answers, behaviour hints
  :proof, :selfie, :document_front, :document_back, :_b64, :passkey_state, :liveness_session   # W12: mobile enrollment proofs + KYC images
]
