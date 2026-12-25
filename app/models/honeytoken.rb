# W8 bots: honeytokens - bait that no legitimate person or program ever uses, so ANY use is
# an alarm with ~zero false positives (Thinkst Canarytokens, AWS honey keys, MITRE Engage).
#
#   kind      planted where                                     tripped when
#   api_key   docs page example, .env.example, openapi sample   used as "Authorization: Bearer"
#   login     decoy staff accounts (finance-admin@...)         anyone tries to sign in as them
#   payee     decoy wallets (@qasid-treasury ...)               anyone sends money to them
#   card      a decoy card number in a "leaked" BIN list        used at a card checkout
#
# A trip: OpsAlerts (deduplicated per token + source), AuditLog, a structured event, and the
# source IP is blocked at Rack::Attack for BotGuard::BLOCK_TTL (+ the API session revoked when there is one).
# Only digests are stored; decoy values are derived from secret_key_base so the bait shown in the
# docs is stable per deployment but not in the source code.
class Honeytoken < ApplicationRecord
  belongs_to :user, optional: true
  KINDS = %w[api_key login payee card].freeze
  DECOY_LOGINS = { "finance-admin@qasidpay.test" => "Finance Admin", "treasury.ops@qasidpay.test" => "Treasury Ops" }.freeze
  DECOY_PAYEES = { "qasid-treasury@qasidpay.test" => "Qasid Treasury", "settlement-float@qasidpay.test" => "Settlement Float" }.freeze
  DECOY_PAN_BODY = "516732009"                                   # QasidPay-looking BIN, never issued

  def self.digest(raw) = OpenSSL::Digest::SHA256.hexdigest(raw.to_s.strip.downcase)

  def self.derived(label, prefix, len = 32)
    mac = OpenSSL::HMAC.hexdigest("SHA256", Rails.application.secret_key_base, "w8-honey:#{label}")
    alnum = mac.to_i(16).to_s(36)
    "#{prefix}#{(alnum * 2)[0, len]}"
  end

  def self.docs_api_key = derived("docs", "sk_live_")
  # The decoy for a local /.env.example (public bait on purpose). Derived like the others, so no
  # key-shaped literal sits in the source (GitHub push protection / Trivy would flag it).
  def self.env_example_key = derived("env-example", "sk_live_")
  def self.openapi_api_key = derived("openapi", "sk_test_")

  def self.decoy_pan
    body = DECOY_PAN_BODY + derived("pan", "", 6).tr("a-z", "1-9").gsub(/\D/, "7")[0, 6]
    body + Card.luhn_digit(body).to_s
  end

  # Idempotent: plants every default bait (and the decoy users behind login/payee bait).
  def self.plant_defaults!
    plant!("api_key", docs_api_key, "docs page curl example")
    plant!("api_key", openapi_api_key, "openapi.json example")
    plant!("api_key", env_example_key, ".env.example (public repo)")
    plant!("card", decoy_pan, "decoy card in leaked BIN list")
    DECOY_LOGINS.merge(DECOY_PAYEES).each do |email, name|
      u = User.find_or_create_by!(email_address: email) do |x|
        x.assign_attributes(full_name: name, password: SecureRandom.base58(40), kyc_tier: 1)
      end
      kind = DECOY_LOGINS.key?(email) ? "login" : "payee"
      plant!(kind, email, "decoy account #{name}", user: u)
      plant!("payee", u.handle, "decoy payee handle @#{u.handle}", user: u) if kind == "payee" && u.try(:handle).present?
    end
    @payee_ids = nil
    count
  end

  def self.plant!(kind, raw, label, user: nil)
    find_or_create_by!(kind:, token_digest: digest(raw)) { |h| h.assign_attributes(label:, user:) }
  rescue ActiveRecord::RecordNotUnique
    find_by!(kind:, token_digest: digest(raw))
  end

  # Cheap membership test for the transfer path: decoy user ids cached per process (60 s).
  def self.payee_user_ids
    @payee_ids = nil if @payee_ids_at && @payee_ids_at < 60.seconds.ago
    @payee_ids ||= begin
      @payee_ids_at = Time.current
      where(kind: "payee").where.not(user_id: nil).distinct.pluck(:user_id).to_set
    end
  end

  # Returns the honeytoken when `raw` is bait (and raises the alarm), else nil.
  def self.check(kind, raw, ip:, session: nil, detail: nil)
    return nil if raw.blank?
    tok = find_by(kind:, token_digest: digest(raw))
    tok&.trip!(ip:, session:, detail:)
    tok
  end

  def trip!(ip:, session: nil, detail: nil)
    self.class.where(id:).update_all(["hits_count = hits_count + 1, last_hit_at = ?, last_hit_ip = ?", Time.current, ip.to_s[0, 64]])
    OpsAlerts.raise!("honeytoken", key: "#{id}:#{ip}", message: "honeytoken #{kind} tripped (#{label}) from #{ip}#{" - #{detail}" if detail}")
    AuditLog.record!("security.honeytoken_tripped", subject: "honeytoken:#{id}", user: session&.user, kind:, label:, ip: ip.to_s, detail:)
    StructuredEvents.emit("audit.honeytoken_tripped", honeytoken_id: id, kind:)
    BotGuard.block!(ip, reason: "honeytoken #{kind}")
    session&.destroy
    true
  end
end
