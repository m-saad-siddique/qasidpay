class Subscription < ApplicationRecord
  include HasPublicId
  public_id_prefix "sub", 16
  belongs_to :merchant
  belongs_to :plan
  belongs_to :user
  belongs_to :mandate
  belongs_to :test_clock, optional: true
  has_many :invoices

  def now = test_clock&.frozen_time || Time.current
  def billable? = %w[trialing active past_due].include?(status)

  def as_api_json
    { id: public_id, object: "subscription", status:, plan: plan.public_id, customer: user.handle, mandate: mandate.public_id,
      current_period_start: current_period_start.to_i, current_period_end: current_period_end.to_i, trial_end: trial_end&.to_i,
      cancel_at_period_end:, canceled_at: canceled_at&.to_i, paused: status == "paused", failed_attempts:,
      next_payment_attempt: next_retry_at&.to_i, test_clock: test_clock&.public_id, livemode: mode == "live", created: created_at.to_i }
  end
end
