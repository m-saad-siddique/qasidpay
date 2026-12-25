# KYC tier upgrade: customer submits identity fields -> simulated NADRA verisys
# check -> ops "maker" requests the tier change -> a DIFFERENT ops "checker" approves
# (MakerChecker kyc_tier_change) -> tier raised.
#
# W6: the identity fields are SEALED with the user's own data key (PiiVault, column
# pii_sealed) instead of plain columns, so closing an account can crypto-shred them.
# Readers/writers keep their names (app.cnic, app.address ...). Rows from before W6 keep
# their AR-encrypted columns until `PiiVault` re-seals them (db/seeds/w6_demo.rb).
class KycApplication < ApplicationRecord
  include HasPublicId
  public_id_prefix "kyc", 14
  belongs_to :user
  belongs_to :ops_approval, optional: true
  encrypts :cnic, deterministic: true   # legacy rows only
  encrypts :address                     # legacy rows only

  SEALED = %i[full_name father_name cnic date_of_birth address cnic_issue_date occupation source_of_funds].freeze
  DATES = %i[date_of_birth cnic_issue_date].freeze

  SEALED.each do |f|
    define_method(f) do
      v = identity.key?(f.to_s) ? identity[f.to_s] : super()
      DATES.include?(f) && v.is_a?(String) ? (Date.iso8601(v) rescue nil) : v
    end
    define_method(:"#{f}=") do |v|
      v = (Date.parse(v.to_s) rescue nil) if DATES.include?(f) && v.present? && !v.is_a?(Date)
      v = nil if v.blank?
      identity[f.to_s] = v.is_a?(Date) ? v.iso8601 : v
      @identity_changed = true
    end
  end

  validates :cnic, format: { with: /\A\d{5}-\d{7}-\d\z/, message: "must look like 35202-1234567-1" }, unless: :shredded?
  validates :full_name, presence: true, length: { maximum: 80 }, unless: :shredded?
  validates :target_tier, inclusion: { in: [1, 2] }
  validate { errors.add(:date_of_birth, "must be 18+") if !shredded? && date_of_birth && date_of_birth > 18.years.ago.to_date }
  before_save :seal_identity

  def shredded? = user&.pii_shredded_at.present?
  def masked_cnic = shredded? ? "shredded" : "#{cnic.to_s[0, 5]}-•••••••-#{cnic.to_s[-1]}"

  # Decrypted identity hash; {} after shredding (every reader then shows nothing).
  def identity
    @identity ||= if pii_sealed.present? && user
                    shredded? ? {} : PiiVault.open(user, "kyc:#{public_id}", pii_sealed)
                  else
                    {}
                  end
  rescue PiiVault::Shredded
    @identity = {}
  end

  # Move legacy plaintext-column data into the sealed blob (idempotent).
  def reseal_legacy!
    return false if pii_sealed.present? || shredded?
    SEALED.each { |f| identity[f.to_s] ||= (v = self[f]).is_a?(Date) ? v.iso8601 : v }
    @identity_changed = true
    save!(validate: false)
  end

  private

  def seal_identity
    return unless @identity_changed && !shredded?
    self.pii_sealed = PiiVault.seal(user, "kyc:#{public_id}", identity.compact)
    SEALED.each { |f| self[f] = nil }   # nothing in the plain (globally keyed) columns
    @identity_changed = false
  end
end
