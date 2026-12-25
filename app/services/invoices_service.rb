# One-off invoices with a hosted page + QR (/i/:token) and reminders.
# Paying = a normal PaymentIntent tied to the invoice; PaymentsService.succeed!
# marks it paid atomically with the payment entry.
module InvoicesService
  Error = Class.new(StandardError)
  REMINDER_DAYS_BEFORE = 3
  MAX_REMINDERS = 3
  module_function

  def create!(merchant:, mode:, items:, due_date:, customer_email: nil, customer_name: nil, customer_handle: nil, memo: nil)
    lines = Array(items).filter_map do |it|
      amt = Integer(it["amount"] || it[:amount]) rescue nil
      desc = (it["description"] || it[:description]).to_s.strip[0, 120]
      { "description" => desc, "amount" => amt } if amt&.positive? && desc.present?
    end
    raise Error, "add at least one line with a description and amount" if lines.empty?
    raise Error, "at most 20 lines" if lines.size > 20
    user = customer_handle.present? ? User.find_by_handle_or_contact(customer_handle) : nil
    raise Error, "no QasidPay user #{customer_handle}" if customer_handle.present? && !user
    due = due_date.is_a?(Date) ? due_date : Date.parse(due_date.to_s)
    attempts = 0
    begin
      # a savepoint, so a retry after RecordNotUnique does not run in an aborted transaction
      inv = Invoice.transaction(requires_new: true) do
        Invoice.create!(merchant:, mode:, number: Invoice.next_number(merchant), user:, amount_minor: lines.sum { _1["amount"] },
          line_items: lines, due_date: due, memo: memo.to_s[0, 300].presence, status: "open",
          customer_email: customer_email.presence || user&.email_address, customer_name: customer_name.presence || user&.full_name)
      end
    rescue ActiveRecord::RecordNotUnique
      retry if (attempts += 1) < 5
      raise
    end
    Event.emit!("invoice.finalized", mode:, merchant:, data: inv.as_api_json)
    Notification.notify!(user, "invoice", "#{merchant.name} sent you an invoice: #{Books.fmt(inv.amount_minor)}", "Due #{due}",
                         url: Rails.application.routes.url_helpers.invoice_page_path(inv.token))
    inv
  rescue Date::Error
    raise Error, "due date is not a valid date"
  end

  # Hosted page "Pay": reuse the open intent, or start a new one.
  def intent_for!(invoice)
    Invoice.transaction(requires_new: true) do
      invoice.lock!
      raise Error, "invoice is #{invoice.status}" unless invoice.status == "open"
      pi = invoice.payment_intent
      if pi && pi.status == "requires_payment"
        raw, digest = PaymentIntent.issue_secret
        pi.update!(client_secret_digest: digest)   # fresh secret for this browser
        next [pi, "#{pi.public_id}_secret_#{raw}"]
      end
      pi, secret = PaymentsService.create!(merchant: invoice.merchant, mode: invoice.mode, amount_minor: invoice.amount_minor,
                                           description: "Invoice #{invoice.number}", invoice:)
      invoice.update!(payment_intent: pi)
      [pi, secret]
    end
  end

  # Called inside PaymentsService.succeed! (intent locked).
  def mark_paid!(intent)
    inv = Invoice.lock.find(intent.invoice_id)
    return if inv.status == "paid"
    inv.update!(status: "paid", paid_at: Time.current, payment_intent: intent)
    Event.emit!("invoice.paid", mode: inv.mode, merchant: inv.merchant, data: inv.as_api_json)
  end

  def void!(invoice)
    Invoice.transaction(requires_new: true) do
      invoice.lock!
      raise Error, "only open invoices can be voided" unless invoice.status == "open"
      invoice.update!(status: "void")
      invoice.payment_intent&.then { |pi| PaymentsService.cancel!(intent: pi, reason: "invoice_voided") if pi.status == "requires_payment" }
      Event.emit!("invoice.voided", mode: invoice.mode, merchant: invoice.merchant, data: invoice.as_api_json)
    end
    invoice
  end

  # Upcoming (due within 3 days) and overdue invoices, at most once a day, max 3.
  def send_reminders!(now: Time.current)
    Invoice.where(status: "open", subscription_id: nil).where("due_date <= ?", (now + REMINDER_DAYS_BEFORE.days).to_date)
           .where("reminders_sent < ?", MAX_REMINDERS).where("last_reminder_at IS NULL OR last_reminder_at < ?", now - 20.hours)
           .find_each.count { |inv| remind!(inv, now:) }
  end

  def remind!(inv, now: Time.current)
    updated = Invoice.where(id: inv.id, reminders_sent: inv.reminders_sent).update_all(reminders_sent: inv.reminders_sent + 1, last_reminder_at: now)
    return false unless updated == 1   # another worker sent it
    overdue = inv.due_date < now.to_date
    Notification.notify!(inv.user, "invoice", "#{overdue ? 'Overdue' : 'Reminder'}: #{inv.merchant.name} invoice #{inv.number}",
      "#{Books.fmt(inv.amount_minor)} #{overdue ? 'was due' : 'is due'} #{inv.due_date}", url: Rails.application.routes.url_helpers.invoice_page_path(inv.token))
    Event.emit!(overdue ? "invoice.overdue" : "invoice.upcoming", mode: inv.mode, merchant: inv.merchant, data: inv.reload.as_api_json)
    true
  end
end
