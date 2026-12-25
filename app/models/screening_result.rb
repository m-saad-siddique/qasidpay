# One sanctions / PEP screening decision (W8 layers). Append-only: a DB trigger refuses
# UPDATE/DELETE and the runtime role only has INSERT. Clearing a hit is done on the
# RiskCase it opened (RiskCasesService.release!/close!), never by editing this record.
class ScreeningResult < ApplicationRecord
  include HasPublicId
  public_id_prefix "scr", 16
  belongs_to :user, optional: true
  belongs_to :merchant, optional: true
  belongs_to :risk_alert, optional: true
  encrypts :query_name          # the screened name: PII, needed by the reviewer only
  def readonly? = persisted?
  def score = score_milli / 1000.0
  scope :hits, -> { where.not(decision: "clear") }
end
