class Merchant < ApplicationRecord
  belongs_to :user, optional: true   # W4: connected sub-merchants may have no login of their own
  has_many :api_keys
  has_many :payment_intents
  has_many :webhook_endpoints
  has_many :settlement_batches
  # W4: marketplace (platform -> connected sub-merchants), links, disputes, billing
  belongs_to :platform, class_name: "Merchant", optional: true
  has_many :connected_accounts, class_name: "Merchant", foreign_key: :platform_id
  has_many :payment_links
  has_many :disputes
  has_many :plans
  has_many :subscriptions
  has_many :invoices
  has_many :test_clocks

  before_validation { self.public_id ||= "mch_#{SecureRandom.alphanumeric(14)}" }
  validates :name, presence: true
  # W8: settlement IBAN = where payouts land. ISO 13616 + MOD 97-10, PK only. Checked whenever it is set or
  # changed (rows written before W8 are repaired by db/seeds/w8_iban_fix.rb, never silently accepted on edit).
  before_validation { self.settlement_iban = Iban.normalize(settlement_iban) if settlement_iban_changed? }
  validates_with Iban::Validator, attributes: [:settlement_iban], country: "PK", allow_blank: true, if: :settlement_iban_changed?

  SETTLEMENT_SPEEDS = %w[instant daily].freeze
  validates :settlement_speed, inclusion: { in: SETTLEMENT_SPEEDS }

  def pending_account(mode) = Account.merchant_pending(self, mode)
  def settled_account(mode) = Account.merchant_settled(self, mode)
  def receivable_account(mode) = Account.merchant_receivable(self, mode)
  def instant_settlement? = settlement_speed == "instant"
  # W8: Integer maths, rounded UP (in the house's favour). Float round-half-up let a merchant
  # split Rs 139 into 100 x Rs 1.39 and pay 3 paisa per piece instead of 3.475 (-14% fees);
  # with a ceiling, fee(a) + fee(b) >= fee(a + b) for every split, so splitting never pays.
  def fee_for(amount_minor) = -(-Integer(amount_minor) * fee_bps).div(10_000)
  # W4
  def reserve_account(mode) = Books.reserve(self, mode)
  def connected? = platform_id.present?
  def frozen_merchant? = frozen_at.present?
  # The balance a merchant can pay out right now (instant: settled; daily: pending).
  def available_account(mode) = instant_settlement? ? settled_account(mode) : pending_account(mode)
  def as_api_json
    { id: public_id, object: "account", name:, email:, type: connected? ? "connected" : "standard", platform: platform&.public_id,
      settlement_speed:, payout_schedule:, reserve_bps:, risk_score:, mcc:, created: created_at.to_i }
  end
end
