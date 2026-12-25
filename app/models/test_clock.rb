# Sandbox time machine (test mode only): subscriptions attached to a clock bill on
# the clock's time, so a year of renewals + dunning can be tested in seconds.
class TestClock < ApplicationRecord
  include HasPublicId
  public_id_prefix "clock", 14
  belongs_to :merchant
  has_many :subscriptions
  def as_api_json = { id: public_id, object: "test_helpers.test_clock", name:, frozen_time: frozen_time.to_i, livemode: false }
end
