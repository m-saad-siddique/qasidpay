class User < ApplicationRecord
  has_secure_password
  has_many :sessions, dependent: :destroy
  has_many :devices, dependent: :destroy
  has_many :webauthn_credentials, dependent: :destroy
  has_many :mobile_devices   # W12: enrolled app installs (hardware-key bound)
  has_one  :merchant
  has_many :accounts

  # Field-level encryption. Deterministic for CNIC so we can still look it up
  # and keep it unique; non-deterministic (stronger) for the TOTP secret.
  encrypts :cnic, deterministic: true
  encrypts :totp_secret

  normalizes :email_address, with: ->(e) { e.strip.downcase }
  normalizes :phone, with: ->(p) { p.gsub(/[^\d+]/, "").presence }
  # W6 (found by the e2e run): an empty CNIC field was stored as "" - encrypted deterministically
  # that is ONE value, so the second sign-up without a CNIC hit the unique index (HTTP 500).
  normalizes :cnic, with: ->(c) { c.to_s.strip.presence }
  validates :cnic, uniqueness: true, allow_nil: true
  normalizes :handle, with: ->(h) { h.to_s.strip.delete_prefix("@").downcase.presence }
  has_many :cards
  has_many :credit_lines
  # W4
  has_many :notifications, dependent: :delete_all
  has_many :pots
  has_many :beneficiaries
  has_many :scheduled_transfers
  has_many :budgets
  has_many :kyc_applications
  has_many :mandates
  has_many :bill_payments
  def frozen_account? = frozen_at.present?
  before_validation(on: :create) { self.handle ||= self.class.suggest_handle(full_name) }
  validates :handle, format: { with: /\A[a-z0-9_.]{3,20}\z/ }, uniqueness: true, allow_nil: true

  def self.suggest_handle(name)
    base = name.to_s.split.first.to_s.downcase.gsub(/[^a-z]/, "")[0, 12].presence || "user"
    loop { h = "#{base}#{rand(10..9999)}"; break h unless exists?(handle: h) }
  end

  def self.find_by_handle_or_contact(input)
    s = input.to_s.strip
    # W3: a handle can never contain "@" ([a-z0-9_.]), so an email skips the handle query (1 round trip less per transfer)
    return find_by(email_address: s.downcase) if s.delete_prefix("@").include?("@")
    find_by(handle: s.delete_prefix("@").downcase) || find_by(email_address: s.downcase) ||
      (s.gsub(/[^\d+]/, "").length >= 10 ? find_by(phone: s.gsub(/[^\d+]/, "")) : nil)
  end

  # People you paid or got paid by recently - one tap to pay again.
  def recent_contacts(limit = 6)
    ids = Transfer.where(sender_id: id, status: "completed").order(id: :desc).limit(40).pluck(:recipient_id) +
          Transfer.where(recipient_id: id, status: "completed").order(id: :desc).limit(40).pluck(:sender_id)
    order = ids.uniq.first(limit)
    User.where(id: order).index_by(&:id).values_at(*order).compact
  end


  validates :email_address, presence: true, uniqueness: true, format: URI::MailTo::EMAIL_REGEXP
  validates :full_name, presence: true, length: { maximum: 80 }
  validates :password, length: { minimum: 12 }, allow_nil: true   # PCI DSS v4: 12+ chars
  validates :cnic, format: { with: /\A\d{5}-\d{7}-\d\z/ }, allow_blank: true

  MAX_FAILED_LOGINS = 5

  # KYC tier -> limits (minor units, PKR paisa). Illustrative numbers for the
  # sandbox; real limits come from the regulator's current EMI rules.
  LIMITS = {
    0 => { per_txn: 0,              daily: 0,              balance: 0 },
    1 => { per_txn: 25_000_00,      daily: 50_000_00,      balance: 200_000_00 },
    2 => { per_txn: 500_000_00,     daily: 1_000_000_00,   balance: 5_000_000_00 }
  }.freeze
  STEP_UP_THRESHOLD = 10_000_00   # transfers above Rs 10,000 need a fresh 2FA code

  def limits = LIMITS.fetch(kyc_tier)
  def ops? = role == "ops"
  def merchant? = role == "merchant"
  def closed? = closed_at.present?   # W6: AccountClosureService
  def locked? = locked_until.present? && locked_until.future?
  def first_name = full_name.split.first

  def wallet(mode = "live") = Account.wallet_for(self, mode)

  # Lockout with exponential back-off: 5 fails -> 1 min, 6 -> 2 min, 7 -> 4 min ...
  def register_failed_login!
    with_lock do
      self.failed_logins += 1
      if failed_logins >= MAX_FAILED_LOGINS
        self.locked_until = (2**(failed_logins - MAX_FAILED_LOGINS)).minutes.from_now
      end
      save!(validate: false)
    end
  end

  def register_successful_login!
    update_columns(failed_logins: 0, locked_until: nil) if failed_logins.positive?
  end

  # ---- TOTP (RFC 6238) ----
  def totp = ROTP::TOTP.new(totp_secret, issuer: "QasidPay Sandbox")

  def verify_totp!(code)
    return false unless totp_secret.present?
    step_time = totp.verify(code.to_s.gsub(/\s/, ""), drift_behind: 30, after: last_totp_step ? Time.at(last_totp_step) : nil)
    return false unless step_time
    # W6: atomic compare-and-set in the database. The old check-then-update let two parallel
    # requests both accept the same code (test/models/totp_race_test.rb proves it); now only
    # the request whose UPDATE moves last_totp_step forward wins - a code works exactly once.
    won = User.where(id:).where("last_totp_step IS NULL OR last_totp_step < ?", step_time).update_all(last_totp_step: step_time) == 1
    self.last_totp_step = step_time if won
    won
  end

  # ---- passkeys ----
  def passkeys? = webauthn_credentials.exists?
  def strong_auth_enrolled? = totp_enabled || passkeys?
  def ensure_webauthn_id! = webauthn_id || (update!(webauthn_id: WebAuthn.generate_user_id) && webauthn_id)

  def sent_today_minor
    Transfer.where(sender_id: id, status: "completed").where(created_at: Time.current.all_day).sum(:amount_minor)
  end
end
