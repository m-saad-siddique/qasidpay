# Passkeys (WebAuthn Level 3). The relying party is our own origin; assertions
# signed for any other origin (a phishing site) fail verification - that is what
# makes passkeys phishing-resistant (NIST SP 800-63B-4 AAL2/AAL3 authenticator).
WebAuthn.configure do |c|
  origin = ENV.fetch("APP_ORIGIN", "https://localhost:8443")
  c.allowed_origins = [origin]
  c.rp_id = URI(origin).host
  c.rp_name = "QasidPay Sandbox"
  c.credential_options_timeout = 120_000
  c.algorithms = %w[ES256 EdDSA RS256]
end
