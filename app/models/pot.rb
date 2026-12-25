# Savings pot: the customer's own e-money in a separate ledger account (pot:<id>).
class Pot < ApplicationRecord
  include HasPublicId
  public_id_prefix "pot", 14
  belongs_to :user
  validates :name, presence: true, length: { maximum: 40 }
  def account = Books.pot(self)
  def balance_minor = account.balance_minor
  def locked? = locked_until.present? && locked_until > Date.current
  def progress = goal_minor.to_i.positive? ? [(balance_minor * 100 / goal_minor), 100].min : nil
end
