# W6
# * trace_context: the W3C traceparent of the request that created the row, so the process
#   that finishes the work later (chain-relayer settles a payment, jobs deliver a webhook)
#   continues the same distributed trace (config/initializers/opentelemetry.rb).
# * crypto-shredding: a per-user data key (wrapped by the vault's transit KEK "qasidpay-pii")
#   seals the user's KYC identity data; destroying the wrapped key after account closure +
#   retention makes every copy unreadable (backups included) while the ledger stays intact.
class W6TracingAndCryptoShredding < ActiveRecord::Migration[8.1]
  def change
    add_column :payment_intents, :trace_context, :string, limit: 64
    add_column :events, :trace_context, :string, limit: 64
    change_table :users, bulk: true do |t|
      t.text :pii_key_wrapped
      t.datetime :closed_at
      t.datetime :pii_shred_after
      t.datetime :pii_shredded_at
    end
    add_column :kyc_applications, :pii_sealed, :text
    # identity now lives in pii_sealed; the plain columns stay only for rows from before W6
    change_column_null :kyc_applications, :full_name, true
    change_column_null :kyc_applications, :cnic, true
    change_column_null :kyc_applications, :date_of_birth, true
    add_index :users, :pii_shred_after, where: "pii_shredded_at IS NULL AND pii_shred_after IS NOT NULL", name: "index_users_pii_shred_due"
  end
end
