# A saved payee for Raast / IBAN transfers. The account title is fetched from the
# bank ("title fetch" = confirmation of payee) BEFORE the first payment.
class Beneficiary < ApplicationRecord
  include HasPublicId
  public_id_prefix "ben", 14
  belongs_to :user
  encrypts :iban
  validates :nickname, presence: true, length: { maximum: 40 }
  validates :kind, inclusion: { in: %w[iban alias] }
  # W8: ISO 13616 IBAN with a MOD 97-10 checksum (Iban), PK only (Raast is domestic): PKkk + 4-letter
  # bank code + 16 characters = 24. A single typo or swapped pair is refused before the bank title fetch.
  before_validation { self.iban = Iban.normalize(iban) if kind == "iban" }
  validates_with Iban::Validator, attributes: [:iban], country: "PK", if: -> { kind == "iban" }
  validates :raast_alias, format: { with: /\A03\d{9}\z/, message: "must be a mobile number like 03001234567" }, if: -> { kind == "alias" }
  def verified? = verified_at.present?
  def destination = kind == "iban" ? iban : "RAAST:#{raast_alias}"
end
