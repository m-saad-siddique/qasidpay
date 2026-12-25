class Invoice < ApplicationRecord
  include HasPublicId
  public_id_prefix "in", 16
  belongs_to :merchant
  belongs_to :user, optional: true
  belongs_to :subscription, optional: true
  belongs_to :payment_intent, optional: true
  encrypts :customer_email, deterministic: true
  before_validation(on: :create) { self.token ||= SecureRandom.urlsafe_base64(24) }
  validates :customer_email, format: URI::MailTo::EMAIL_REGEXP, allow_blank: true
  validates :memo, length: { maximum: 300 }

  def overdue? = status == "open" && due_date < Date.current
  # W8 appsec (fuzz): numbers are count+1 per merchant, so two concurrent creates picked the
  # same number; the unique index refused one and its retry ran inside the already-aborted
  # transaction (PG::InFailedSqlTransaction -> HTTP 500). Numbering is now serialized per
  # merchant for the rest of the caller's transaction (callers create the invoice in it).
  NUMBER_LOCK = 0x51_0001   # pg_advisory_xact_lock(key1 = this namespace, key2 = merchant id)
  def self.next_number(merchant)
    connection.execute(sanitize_sql_array(["SELECT pg_advisory_xact_lock(?, ?)::text", NUMBER_LOCK, merchant.id])) if connection.transaction_open?
    "QP-#{merchant.id}-#{format('%05d', merchant_invoice_seq(merchant))}"
  end
  # highest number used + 1 (count + 1 repeated a number after any gap)
  def self.merchant_invoice_seq(merchant)
    where(merchant:).maximum(Arel.sql("substring(number from '-([0-9]{1,12})$')::bigint")).to_i + 1
  end

  def as_api_json
    { id: public_id, object: "invoice", number:, status:, amount_due: status == "paid" ? 0 : amount_minor, amount: amount_minor, currency: "PKR",
      customer_email:, customer_name:, lines: line_items, due_date: due_date.iso8601, paid_at: paid_at&.to_i,
      hosted_invoice_url: Rails.application.routes.url_helpers.invoice_page_path(token), subscription: subscription&.public_id,
      payment_intent: payment_intent&.public_id, attempt_count:, livemode: mode == "live", created: created_at.to_i }
  end
end
