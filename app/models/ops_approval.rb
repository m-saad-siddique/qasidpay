# Maker-checker ("four eyes") request for a dangerous ops action. One ops user
# requests, a DIFFERENT ops user approves (enforced here AND by a DB CHECK).
class OpsApproval < ApplicationRecord
  ACTIONS = %w[ledger_reversal settlement_rerun kyc_tier_change freeze_clear large_payout].freeze   # W8 layers: the last two
  TTL = 24.hours

  belongs_to :requested_by, class_name: "User"
  belongs_to :decided_by, class_name: "User", optional: true

  before_validation(on: :create) do
    self.public_id ||= "apr_#{SecureRandom.alphanumeric(14)}"
    self.expires_at ||= TTL.from_now
  end
  validates :action, inclusion: { in: ACTIONS }
  validates :reason, presence: true, length: { minimum: 10, maximum: 500 }
  validate :decider_is_not_requester

  scope :pending, -> { where(status: "pending") }

  def expired? = expires_at <= Time.current
  def summary
    case action
    when "ledger_reversal" then "Reverse journal entry ##{params['journal_entry_id']} (#{params['reference']})"
    when "settlement_rerun" then params["batch_id"] ? "Re-pay failed settlement batch ##{params['batch_id']}" : "Run settlement now (#{params['mode']} book)"
    when "freeze_clear" then "Lift the money-out freeze ##{params['freeze_id']} (#{params['mode']} book): #{params['reason']}"
    when "large_payout" then "Release payout #{params['public_id']} of #{Books.fmt(params['amount_minor'].to_i)} to #{params['iban_masked']} (#{params['mode']})"
    when "kyc_tier_change" then "KYC tier #{params['from_tier']} → #{params['to_tier']} for #{params['email']}"
    end
  end

  private

  def decider_is_not_requester
    errors.add(:decided_by, "must be a different ops user (four eyes)") if decided_by_id && decided_by_id == requested_by_id
  end
end
