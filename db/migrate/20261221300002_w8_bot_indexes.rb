# W8 bots: indexes for BehaviourRisk (synchronous, on the transfer path) and FlowAnomaly.
#   (sender_id, recipient_id) completed  -> "paid this payee before?" without walking the sender's history
#   (recipient_id, created_at)           -> "how many different people paid this payee in the last hour?" (fan-in)
#   BRIN (created_at)                    -> the last-hour window scans of the mule detector (tiny, append-only table)
class W8BotIndexes < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def up
    add_index :transfers, %i[sender_id recipient_id], where: "status = 'completed'", name: "index_transfers_sender_payee_completed",
              algorithm: :concurrently, if_not_exists: true
    add_index :transfers, %i[recipient_id created_at], include: %i[sender_id status amount_minor], name: "index_transfers_recipient_recent",
              algorithm: :concurrently, if_not_exists: true
    add_index :transfers, :created_at, using: :brin, name: "index_transfers_created_brin", algorithm: :concurrently, if_not_exists: true
  end

  def down
    remove_index :transfers, name: "index_transfers_sender_payee_completed", algorithm: :concurrently, if_exists: true
    remove_index :transfers, name: "index_transfers_recipient_recent", algorithm: :concurrently, if_exists: true
    remove_index :transfers, name: "index_transfers_created_brin", algorithm: :concurrently, if_exists: true
  end
end
