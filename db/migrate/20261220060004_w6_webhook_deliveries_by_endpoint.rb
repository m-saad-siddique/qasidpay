# W6 (found by the final e2e run at high host load): the merchant's per-mode "Recent deliveries"
# list (latest 20 for the endpoints of one mode) walked webhook_deliveries backwards by id and
# filtered by endpoint - with 158k sandbox deliveries and 9 live ones the Live page scanned them
# all and hit the statement timeout. (endpoint, id) answers "latest N of these endpoints" directly
# and replaces the single-column (endpoint) index it extends.
class W6WebhookDeliveriesByEndpoint < ActiveRecord::Migration[8.1]
  disable_ddl_transaction!

  def up
    add_index :webhook_deliveries, [:webhook_endpoint_id, :id], name: "index_webhook_deliveries_on_endpoint_and_id",
              algorithm: :concurrently, if_not_exists: true
    remove_index :webhook_deliveries, name: "index_webhook_deliveries_on_webhook_endpoint_id", algorithm: :concurrently, if_exists: true
  end

  def down
    add_index :webhook_deliveries, :webhook_endpoint_id, algorithm: :concurrently, if_not_exists: true
    remove_index :webhook_deliveries, name: "index_webhook_deliveries_on_endpoint_and_id", algorithm: :concurrently, if_exists: true
  end
end
