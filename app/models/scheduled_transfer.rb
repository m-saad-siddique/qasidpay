# Standing order / scheduled payment: to a QasidPay user (P2P) or a bank beneficiary (Raast).
class ScheduledTransfer < ApplicationRecord
  include HasPublicId
  public_id_prefix "so", 14
  belongs_to :user
  belongs_to :beneficiary, optional: true
  belongs_to :recipient, class_name: "User", optional: true
  has_many :runs, class_name: "ScheduledTransferRun"
  FREQUENCIES = %w[once daily weekly monthly].freeze
  validates :frequency, inclusion: { in: FREQUENCIES }
  def payee_label = beneficiary ? "#{beneficiary.nickname} · #{beneficiary.iban_masked}" : "@#{recipient.handle}"
  def advance(date) = { "daily" => date + 1, "weekly" => date + 7, "monthly" => date.next_month }[frequency]
end
