class Plan < ApplicationRecord
  include HasPublicId
  public_id_prefix "plan", 14
  belongs_to :merchant
  has_many :subscriptions
  validates :name, presence: true, length: { maximum: 80 }
  INTERVALS = %w[day week month year].freeze
  validates :interval, inclusion: { in: INTERVALS }   # W8 fuzz: the DB CHECK (plan_interval_valid) answered a bad interval with a 500
  validates :interval_count, numericality: { in: 1..12 }
  validates :trial_days, numericality: { in: 0..90 }
  validates :amount_minor, numericality: { only_integer: true, greater_than_or_equal_to: 100 }   # W8 fuzz: DB CHECK plan_amount_min answered amount=99 with a 500

  def advance(from, n = 1) = from + (interval_count * n).public_send(interval)
  def label = "#{Books.fmt(amount_minor)} / #{interval_count == 1 ? interval : "#{interval_count} #{interval}s"}"

  def as_api_json
    { id: public_id, object: "plan", name:, amount: amount_minor, currency: "PKR", interval:, interval_count:, trial_period_days: trial_days,
      active:, livemode: mode == "live", created: created_at.to_i }
  end
end
