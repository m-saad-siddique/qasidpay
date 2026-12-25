class CreditLine < ApplicationRecord
  belongs_to :user
  LIMITS = { 0 => 0, 1 => 5_000_00, 2 => 25_000_00 }.freeze
  def receivable = Account.credit_receivable(user, mode)
  def used_minor = receivable.reload.balance_minor
  def available_minor = [limit_minor - used_minor, 0].max
end
