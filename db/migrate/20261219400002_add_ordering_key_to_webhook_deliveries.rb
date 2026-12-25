# W3: ordered delivery per OBJECT within an endpoint (payment_intent.succeeded before
# .settled before .refunded for the same pi_...), parallel across objects.
# Strict per-endpoint ordering capped one endpoint at 1 / round-trip time (measured
# ~7 deliveries/s on the busy benchmark host vs ~300 events/s produced at 150 payments/s).
class AddOrderingKeyToWebhookDeliveries < ActiveRecord::Migration[8.1]
  def up
    add_column :webhook_deliveries, :ordering_key, :string
    execute <<~SQL
      UPDATE webhook_deliveries d SET ordering_key = COALESCE(e.payload #>> '{data,id}', e.public_id)
        FROM events e WHERE e.id = d.event_id AND d.status = 'pending'
    SQL
    add_index :webhook_deliveries, [:webhook_endpoint_id, :ordering_key, :id], where: "status = 'pending'",
              name: "index_webhook_deliveries_pending_by_object"
  end

  def down
    remove_index :webhook_deliveries, name: "index_webhook_deliveries_pending_by_object"
    remove_column :webhook_deliveries, :ordering_key
  end
end
