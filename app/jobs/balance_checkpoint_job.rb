# W3: cut balance checkpoints for hot accounts (track_balance = false) that got at
# least MIN_NEW postings since their last checkpoint. Reads of a hot balance then sum
# only the tail since the checkpoint instead of the account's whole history.
class BalanceCheckpointJob < ApplicationJob
  queue_as :ledger
  MIN_NEW = 200

  def perform(min_new: MIN_NEW)
    ids = Account.where(track_balance: false).pluck(:id)
    BalanceCheckpoint.capture!(ids, min_new_postings: min_new)
  end
end
