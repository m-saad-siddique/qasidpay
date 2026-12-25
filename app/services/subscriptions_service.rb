# Recurring billing on a wallet mandate (customer consent), with dunning.
#
#   renewal: invoice for the new period (UNIQUE subscription+period_start: two billing
#            workers can't bill the same period twice) -> PaymentIntent charged
#            off-session on the mandate -> normal payment entry "payment:<pi>"
#   failure: past_due, retries after DUNNING (1, 3, 5 days); then "unpaid" (Stripe default)
#   cancel:  now or at period end; pause/resume (no invoices while paused)
#   test clocks: a subscription on a TestClock bills on the clock's time (sandbox only)
module SubscriptionsService
  Error = Class.new(StandardError)
  DUNNING = [1.day, 3.days, 5.days].freeze
  module_function

  def consent!(user:, merchant:, mode:, max_amount_minor:, ip: nil)
    Mandate.transaction(requires_new: true) do
      existing = Mandate.lock.find_by(user:, merchant:, mode:, status: "active")
      return existing if existing && existing.max_amount_minor >= max_amount_minor
      existing&.revoke!
      Mandate.create!(user:, merchant:, mode:, max_amount_minor:, consented_at: Time.current, consent_ip: ip,
        consent_text: "I authorise #{merchant.name} to charge my QasidPay wallet up to #{Books.fmt(max_amount_minor)} per payment until I cancel.")
    end
  rescue ActiveRecord::RecordNotUnique
    Mandate.find_by!(user:, merchant:, mode:, status: "active")
  end

  def subscribe!(plan:, user:, mandate:, test_clock: nil)
    raise Error, "plan is not active" unless plan.active
    raise Error, "mandate does not belong to this customer and merchant" unless mandate.user_id == user.id && mandate.merchant_id == plan.merchant_id && mandate.active?
    raise Error, "plan amount exceeds the mandate limit" if plan.amount_minor > mandate.max_amount_minor
    raise Error, "test clocks are sandbox-only" if test_clock && plan.mode != "test"
    now = test_clock&.frozen_time || Time.current
    sub = Subscription.transaction(requires_new: true) do
      trial = plan.trial_days.positive?
      s = Subscription.create!(merchant: plan.merchant, plan:, user:, mandate:, test_clock:, mode: plan.mode,
        status: trial ? "trialing" : "active", current_period_start: now,
        current_period_end: trial ? now + plan.trial_days.days : plan.advance(now), trial_end: (now + plan.trial_days.days if trial))
      Event.emit!("customer.subscription.created", mode: s.mode, merchant: s.merchant, data: s.as_api_json)
      s
    end
    bill_period!(sub, sub.current_period_start, sub.current_period_end) unless sub.status == "trialing"
    Notification.notify!(user, "subscription", "Subscribed to #{plan.name}", plan.label)
    sub.reload
  end

  # Everything due now (or at each clock's time). Safe to run from many workers.
  def run_due!(clock: nil)
    scope = Subscription.where(status: %w[trialing active past_due])
    scope = clock ? scope.where(test_clock: clock) : scope.where(test_clock_id: nil)
    scope.pluck(:id).sum { |id| process!(Subscription.find(id)) }
  end

  # Returns the number of billing actions taken for this subscription.
  def process!(sub)
    now = sub.now
    if sub.status == "past_due"
      return 0 unless sub.next_retry_at && sub.next_retry_at <= now
      inv = sub.invoices.where(status: "open").order(:id).last
      return inv ? (charge!(inv, sub) ; 1) : 0
    end
    return 0 if sub.current_period_end > now
    if sub.cancel_at_period_end
      cancel!(sub, at_period_end: false)
      return 1
    end
    from = sub.current_period_end
    to = sub.plan.advance(from)
    bill_period!(sub, from, to)
    1
  end

  def bill_period!(sub, from, to)
    inv = Invoice.transaction(requires_new: true) do
      s = Subscription.lock.find(sub.id)
      next nil if s.invoices.exists?(period_start: from)
      i = Invoice.create!(merchant: s.merchant, user: s.user, subscription: s, mode: s.mode, number: Invoice.next_number(s.merchant),
            customer_name: s.user.full_name, customer_email: s.user.email_address, amount_minor: s.plan.amount_minor,
            line_items: [{ "description" => "#{s.plan.name} (#{from.to_date} – #{to.to_date})", "amount" => s.plan.amount_minor }],
            due_date: from.to_date, period_start: from, period_end: to, status: "open")
      s.update!(current_period_start: from, current_period_end: to, status: s.status == "trialing" ? "active" : s.status, trial_end: s.trial_end)
      Event.emit!("invoice.created", mode: s.mode, merchant: s.merchant, data: i.as_api_json)
      i
    end
    charge!(inv, sub.reload) if inv
  rescue ActiveRecord::RecordNotUnique
    nil   # another worker billed this period
  end

  def charge!(invoice, sub)
    mandate = Mandate.find(sub.mandate_id)
    unless mandate.active? && invoice.amount_minor <= mandate.max_amount_minor
      return fail!(invoice, sub, "mandate_#{mandate.active? ? 'limit' : 'revoked'}")
    end
    pi, = PaymentsService.create!(merchant: sub.merchant, mode: sub.mode, amount_minor: invoice.amount_minor,
                                  description: "#{sub.plan.name} · #{invoice.number}", invoice:, metadata: { "subscription" => sub.public_id })
    invoice.update!(payment_intent: pi, attempt_count: invoice.attempt_count + 1)
    PaymentsService.confirm!(intent: pi, customer: sub.user)   # off-session, on the mandate
    sub.update!(status: "active", failed_attempts: 0, next_retry_at: nil)
    Event.emit!("customer.subscription.updated", mode: sub.mode, merchant: sub.merchant, data: sub.as_api_json)
    true
  rescue PaymentsService::Error => e
    fail!(invoice, sub, e.code)
  end

  def fail!(invoice, sub, code)
    attempt = sub.failed_attempts + 1
    retry_in = DUNNING[attempt - 1]
    sub.update!(failed_attempts: attempt, status: retry_in ? "past_due" : "unpaid", next_retry_at: retry_in && sub.now + retry_in)
    invoice.update!(status: "uncollectible") unless retry_in
    Event.emit!("invoice.payment_failed", mode: sub.mode, merchant: sub.merchant, data: invoice.as_api_json.merge(failure_code: code))
    Event.emit!("customer.subscription.updated", mode: sub.mode, merchant: sub.merchant, data: sub.as_api_json)
    Notification.notify!(sub.user, "subscription", "Payment for #{sub.plan.name} failed",
      retry_in ? "We'll retry on #{(sub.now + retry_in).to_date}. Add money to keep your subscription." : "Your subscription is unpaid.")
    false
  end

  def cancel!(sub, at_period_end: false)
    Subscription.transaction(requires_new: true) do
      sub.lock!
      raise Error, "already canceled" if sub.status == "canceled"
      if at_period_end
        sub.update!(cancel_at_period_end: true)
        Event.emit!("customer.subscription.updated", mode: sub.mode, merchant: sub.merchant, data: sub.as_api_json)
      else
        sub.update!(status: "canceled", canceled_at: sub.now, next_retry_at: nil)
        Event.emit!("customer.subscription.deleted", mode: sub.mode, merchant: sub.merchant, data: sub.as_api_json)
      end
    end
    sub
  end

  def pause!(sub)
    raise Error, "only active subscriptions can be paused" unless sub.status == "active"
    sub.update!(status: "paused", paused_at: sub.now)
    Event.emit!("customer.subscription.paused", mode: sub.mode, merchant: sub.merchant, data: sub.as_api_json)
    sub
  end

  # Resume starts a fresh period now (no back-billing for the paused time).
  def resume!(sub)
    raise Error, "subscription is not paused" unless sub.status == "paused"
    sub.update!(status: "active", paused_at: nil, current_period_end: sub.now)
    Event.emit!("customer.subscription.resumed", mode: sub.mode, merchant: sub.merchant, data: sub.as_api_json)
    process!(sub.reload)
    sub.reload
  end

  def advance_clock!(clock, to:)
    to = Time.zone.at(Integer(to)) unless to.is_a?(Time) || to.is_a?(ActiveSupport::TimeWithZone)
    raise Error, "a test clock can only move forward" if to <= clock.frozen_time
    raise Error, "advance at most 2 years at a time" if to > clock.frozen_time + 2.years
    clock.update!(frozen_time: to)
    actions = 0
    100.times { n = run_due!(clock: clock.reload); actions += n; break if n.zero? }
    Event.emit!("test_helpers.test_clock.ready", mode: "test", merchant: clock.merchant, data: clock.as_api_json.merge(actions:))
    actions
  end
end
