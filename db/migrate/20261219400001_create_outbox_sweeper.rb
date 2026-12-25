# W3: transactional outbox swept in batches instead of one background job per event.
#
#  events.fanned_out_at          NULL = not yet fanned out to webhook endpoints
#  notifications.pushed_at       NULL = not yet pushed live to open browser tabs
#  webhook_deliveries.locked_until  crash-safe lease while one runner is delivering it
#
# Partial indexes keep the "what is left to do" queries tiny no matter how big the
# history gets. Existing rows were already handled by the old per-event jobs.
class CreateOutboxSweeper < ActiveRecord::Migration[8.1]
  def up
    add_column :events, :fanned_out_at, :datetime
    add_column :notifications, :pushed_at, :datetime
    add_column :webhook_deliveries, :locked_until, :datetime
    execute "UPDATE events SET fanned_out_at = created_at"
    execute "UPDATE notifications SET pushed_at = created_at"
    add_index :events, :id, where: "fanned_out_at IS NULL", name: "index_events_unfanned"
    add_index :notifications, :id, where: "pushed_at IS NULL", name: "index_notifications_unpushed"
    # the head of each endpoint's queue (ordered delivery) and the due-retry scan
    add_index :webhook_deliveries, [:webhook_endpoint_id, :id], where: "status = 'pending'", name: "index_webhook_deliveries_pending_head"
  end

  def down
    remove_index :webhook_deliveries, name: "index_webhook_deliveries_pending_head"
    remove_index :notifications, name: "index_notifications_unpushed"
    remove_index :events, name: "index_events_unfanned"
    remove_column :webhook_deliveries, :locked_until
    remove_column :notifications, :pushed_at
    remove_column :events, :fanned_out_at
  end
end
