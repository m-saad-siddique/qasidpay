# Transactional outbox, swept in batches (W3).
#
# Business code only INSERTs: an `events` row (merchant webhooks) or a `notifications`
# row (in-app bell), in the same transaction as the money movement. Nothing is
# enqueued per payment. One sweeper (OutboxJob, a loop that never runs twice at once)
# picks up what is left to do:
#
#   fan_out!       events WHERE fanned_out_at IS NULL, oldest first, FOR UPDATE SKIP LOCKED,
#                  500 at a time -> one INSERT of all webhook_deliveries + one UPDATE
#   push_notifications!  notifications WHERE pushed_at IS NULL -> Turbo Stream broadcasts
#                  (one unread-count update per user per batch, not per notification)
#   endpoints_due  endpoints whose OLDEST pending delivery is due -> WebhookEndpointJob each
#
# Guarantees
#   at-least-once  a row is marked done in the same transaction that did the work; a crash
#                  before COMMIT leaves it for the next sweep (receivers dedupe on event id)
#   ordering       per endpoint AND object (one payment's succeeded -> settled -> refunded
#                  arrive in that order): only a delivery with no older pending delivery
#                  for the same object is claimed (claim_next!); a failing one is retried
#                  with back-off and holds back only its own object. Different objects go
#                  out in parallel (strict per-endpoint order would cap an endpoint at
#                  1 / round-trip time - measured ~7/s on the busy host)
#   PgBouncer      only row locks and leases (locked_until) inside short transactions; no
#                  session advisory locks, no LISTEN - safe in transaction pooling mode
module Outbox
  BATCH = 500
  LEASE = 60.seconds
  RUNNERS = 4   # parallel drainers per endpoint (WebhookEndpointJob concurrency limit)

  module_function

  # -> number of events fanned out
  def fan_out!(limit: BATCH)
    Event.transaction do
      events = Event.where(fanned_out_at: nil).order(:id).limit(limit).lock("FOR UPDATE SKIP LOCKED").to_a
      if events.any?
        endpoints = WebhookEndpoint.where(merchant_id: events.filter_map(&:merchant_id).uniq, enabled: true).group_by { [_1.merchant_id, _1.mode] }
        now = Time.current
        rows = events.flat_map do |e|
          endpoints.fetch([e.merchant_id, e.mode], []).map do |ep|
            { event_id: e.id, webhook_endpoint_id: ep.id, ordering_key: Outbox.ordering_key(e), status: "pending", attempts: 0,
              next_attempt_at: now, created_at: now, updated_at: now }
          end
        end
        WebhookDelivery.insert_all(rows, unique_by: %i[event_id webhook_endpoint_id]) if rows.any?
        Event.where(id: events.map(&:id)).update_all(fanned_out_at: now)
      end
      events.size
    end
  end

  # -> number of notifications pushed
  def push_notifications!(limit: BATCH)
    Notification.transaction do
      list = Notification.where(pushed_at: nil).order(:id).limit(limit).lock("FOR UPDATE SKIP LOCKED").includes(:user).to_a
      if list.any?
        list.each(&:broadcast_prepend!)
        list.map(&:user).uniq.each { Notification.broadcast_unread_count!(_1) }
        Notification.where(id: list.map(&:id)).update_all(pushed_at: Time.current)
      end
      list.size
    end
  end

  # Endpoints that have a due head-of-queue delivery (new or a retry whose back-off is over).
  # -> { endpoint_id => number of due deliveries }
  def endpoints_due
    WebhookDelivery.where(status: "pending").where("next_attempt_at <= ?", Time.current)
                   .where("locked_until IS NULL OR locked_until < ?", Time.current).group(:webhook_endpoint_id).count
  end

  # The object an event is about (pi_..., re_..., tr_...): deliveries for the same object
  # reach an endpoint strictly in order; different objects go out in parallel.
  def ordering_key(event) = event.payload.dig("data", "id").presence&.to_s || event.public_id

  # Claim the next deliverable delivery of an endpoint: the oldest pending one whose
  # object has no OLDER pending delivery (so a payment's events are never reordered,
  # and a failing one holds back only its own object's later events), due and not leased.
  # SKIP LOCKED lets several runners drain one endpoint in parallel.
  def claim_next!(endpoint_id)
    WebhookDelivery.transaction do
      id = WebhookDelivery.connection.select_value(WebhookDelivery.sanitize_sql_array([<<~SQL, endpoint_id]), "Outbox claim")
        SELECT d.id FROM webhook_deliveries d
         WHERE d.webhook_endpoint_id = ? AND d.status = 'pending' AND d.next_attempt_at <= now()
           AND (d.locked_until IS NULL OR d.locked_until < now())
           AND NOT EXISTS (SELECT 1 FROM webhook_deliveries o
                            WHERE o.webhook_endpoint_id = d.webhook_endpoint_id AND o.status = 'pending'
                              AND o.ordering_key = d.ordering_key AND o.id < d.id)
         ORDER BY d.id LIMIT 1 FOR UPDATE SKIP LOCKED
      SQL
      WebhookDelivery.where(id:).update_all(locked_until: LEASE.from_now) if id
      id
    end
  end

  # One signed attempt for a claimed delivery; never raises for HTTP problems.
  # -> :delivered | :retry | :failed
  def attempt!(d)
    ep = d.webhook_endpoint
    unless ep.enabled
      d.update!(status: "failed", last_error: "endpoint disabled", locked_until: nil)
      return :failed
    end
    body = JSON.generate(d.event.payload.merge(id: d.event.public_id, created: d.event.created_at.to_i, livemode: d.event.mode == "live"))
    code = begin
      # W6: the delivery continues the trace of the request that emitted the event.
      Tracing.with_parent(d.event.trace_context, "webhook.deliver", attributes: { "qasidpay.event_type" => d.event.event_type,
                          "qasidpay.endpoint_id" => ep.id, "qasidpay.attempt" => d.attempts + 1 }) do
        SafeHttp.post(ep.url, body, { "Content-Type" => "application/json", "User-Agent" => "QasidPay-Webhooks/1.0",
                                       "QasidPay-Signature" => ep.signature_header(body) }, mode: ep.mode)
      end
    rescue SafeHttp::Blocked => e
      # Policy refusal is permanent: stop retrying, switch the endpoint off, tell ops.
      ep.update_columns(enabled: false, disabled_reason: "ssrf_guard: #{e.message}"[0, 250])
      d.update!(status: "failed", last_error: "blocked: #{e.message}"[0, 250], next_attempt_at: nil, attempts: d.attempts + 1, locked_until: nil)
      return :failed
    rescue StandardError => e
      d.last_error = e.class.name
      0
    end
    d.attempts += 1
    if code.between?(200, 299)
      d.update!(status: "delivered", response_code: code, next_attempt_at: nil, locked_until: nil)
      :delivered
    else
      final = d.attempts >= WebhookDelivery::MAX_ATTEMPTS
      d.update!(status: final ? "failed" : "pending", response_code: code, next_attempt_at: final ? nil : d.backoff.from_now, locked_until: nil)
      final ? :failed : :retry
    end
  end

  # Deliver an endpoint's queue in order until it is empty, blocked by a retry, or the
  # time budget is used up. -> number of attempts made
  def drain_endpoint!(endpoint_id, budget: 20.seconds)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + budget.to_f
    n = 0
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      id = claim_next!(endpoint_id) or break
      n += 1
      attempt!(WebhookDelivery.includes(:event, :webhook_endpoint).find(id))   # a retry only holds back its own object
    end
    n
  end
end
