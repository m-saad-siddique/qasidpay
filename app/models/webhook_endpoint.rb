class WebhookEndpoint < ApplicationRecord
  belongs_to :merchant
  encrypts :secret, :previous_secret
  before_validation { self.secret ||= self.class.new_secret }
  validates :url, presence: true, length: { maximum: 500 }
  validate :url_is_safe, if: -> { url_changed? || new_record? }

  def self.new_secret = "whsec_#{SecureRandom.alphanumeric(32)}"

  # Secret rotation with an overlap window (the Stripe model): for `overlap` both the
  # new and the old secret sign every delivery (two v1= values), so the merchant can
  # deploy the new secret without dropping a single event.
  def rotate_secret!(overlap: 24.hours)
    update!(previous_secret: secret, previous_secret_expires_at: overlap.positive? ? overlap.from_now : nil, secret: self.class.new_secret)
    secret
  end

  def signing_secrets = [secret, (previous_secret if previous_secret_expires_at&.future?)].compact

  #  QasidPay-Signature: t=1734500000,v1=<hmac new>[,v1=<hmac old>]
  def signature_header(body, t = Time.now.to_i)
    (["t=#{t}"] + signing_secrets.map { "v1=#{OpenSSL::HMAC.hexdigest('SHA256', _1, "#{t}.#{body}")}" }).join(",")
  end

  private

  def url_is_safe
    SafeHttp.vet!(url, mode:)
  rescue SafeHttp::Blocked => e
    errors.add(:url, e.message)
  end
end
