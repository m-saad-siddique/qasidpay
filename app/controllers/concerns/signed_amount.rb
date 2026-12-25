# A QR with a fixed amount must not be editable by whoever holds the link:
# the amount is signed (HMAC) so changing "?a=" in the URL breaks it.
module SignedAmount
  def self.verifier = Rails.application.message_verifier("qr-amount")
  def self.sign(amount_minor, note = nil) = verifier.generate({ "a" => amount_minor, "n" => note.to_s[0, 60] }, expires_in: 30.days)
  def self.read(token) = token.present? ? verifier.verified(token) : nil
end
