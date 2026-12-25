# Exactly-once for retried requests (the Stripe model).
#
#   result = Idempotency.run(scope: "user:7", key: header, fingerprint: fp) do
#     [201, { id: "tr_..." }]          # your work; return [status, body]
#   end
#
# Outcomes:
#   first call                 -> runs the block, stores the response IN THE SAME transaction
#   retry after success        -> returns the stored response, block NOT run again
#   retry while still running  -> 409 (another request owns the key right now)
#   same key, different body   -> 422 (client bug: keys must not be reused)
#   crashed half-way           -> nothing was committed, key lock expires, retry runs again
#   block returns [s, b, NOT_STORED] -> the answer is sent and the block's work commits, but the
#                                 key is released (no stored answer): a "not yet" such as W12's
#                                 behaviour step-up, which the client retries with the SAME key
#                                 once it can prove presence. Only for answers that moved no money.
#   still running after 30 s   -> still 409: the owner holds the key ROW LOCK for its whole run
#
# W8 load (docs/upgrade/W8-parts/load.md): the 30 s lease used to be the only guard. On a busy host a
# transfer took > 30 s, the client's retry (same key) took the "expired" key over and ran the block
# again while the first run was still going: both committed -> one key, two transfers (soak run,
# tr_YDrVWfvQjOEBVGOJ). Now the owner's transaction locks the key row first, and a takeover must win
# that row lock (SKIP LOCKED, never waits): it is free only when the owner committed (finished ->
# replay) or died (its transaction rolled back -> safe to run again). The lease is only a hint.
module Idempotency
  LOCK_TTL = 30.seconds
  NOT_STORED = :not_stored
  Response = Data.define(:status, :body, :replayed)
  Claim = Data.define(:id, :lease)   # lease = this owner's locked_until: the fencing token of a takeover

  def self.run(scope:, key:, fingerprint:)
    raise ArgumentError, "Idempotency-Key must be 8-100 chars [A-Za-z0-9_-]" unless key.to_s.match?(/\A[\w-]{8,100}\z/)

    c = claim(scope, key, fingerprint)
    return c if c.is_a?(Response)
    claimed = c.id

    owned = true
    IdempotencyKey.transaction do
      # hold the key row until commit/rollback (see the header): no takeover while we run.
      # Our own lease must still be on it: a takeover writes a new one (fencing token).
      unless IdempotencyKey.where(id: claimed, status: "started", locked_until: c.lease).lock("FOR UPDATE").pick(:id)
        owned = false   # someone took the key over between our claim and this lock: theirs now
        raise ActiveRecord::Rollback
      end
      status, body, disposition = yield
      if status >= 500
        raise ActiveRecord::Rollback   # server error: do not remember it, allow retry
      end
      if disposition == NOT_STORED
        IdempotencyKey.where(id: claimed).delete_all   # we hold its row lock; a waiting retry then claims it afresh
        return Response.new(status:, body:, replayed: false)
      end
      IdempotencyKey.where(id: claimed).update_all(status: "finished", response_status: status,
        response_body: body, locked_until: nil, updated_at: Time.current)
      return Response.new(status:, body:, replayed: false)
    end
    return in_progress unless owned
    release(claimed)
    Response.new(status: 500, body: { error: { type: "api_error", message: "internal error, safe to retry" } }, replayed: false)
  rescue StandardError
    release(claimed) if claimed && owned
    raise
  end

  # Returns a Claim (we own the key) or a Response (someone else / replay).
  def self.claim(scope, key, fingerprint)
    now = Time.current
    lease = (now + LOCK_TTL).floor(6)   # microseconds: exactly what timestamp(6) stores, so it compares equal
    inserted = IdempotencyKey.insert_all(
      [{ scope:, key:, fingerprint:, status: "started", locked_until: lease, created_at: now, updated_at: now }],
      unique_by: %i[scope key], returning: %w[id])
    return Claim.new(id: inserted.rows.first.first, lease:) if inserted.rows.any?

    rec = IdempotencyKey.find_by!(scope:, key:)
    if rec.fingerprint != fingerprint
      return Response.new(status: 422, body: { error: { type: "idempotency_error",
        message: "Idempotency-Key reused with a different request body" } }, replayed: false)
    end
    return Response.new(status: rec.response_status, body: rec.response_body, replayed: true) if rec.status == "finished"

    # Still "started". Take it over only if the previous owner's lock expired (it crashed).
    taken = IdempotencyKey.transaction(requires_new: true) do
      # the lease expired - but only a DEAD owner releases the row lock (W8 load); a live one -> 409
      id = IdempotencyKey.where(id: rec.id, status: "started").where("locked_until < ?", now).lock("FOR UPDATE SKIP LOCKED").pick(:id)
      id ? IdempotencyKey.where(id:).update_all(locked_until: lease, updated_at: now) : 0
    end
    return Claim.new(id: rec.id, lease:) if taken == 1
    in_progress
  end

  def self.in_progress
    Response.new(status: 409, body: { error: { type: "idempotency_error",
      message: "A request with this Idempotency-Key is still in progress" } }, replayed: false)
  end

  def self.release(id) = IdempotencyKey.where(id:, status: "started").delete_all

  def self.fingerprint(request)
    OpenSSL::Digest::SHA256.hexdigest([request.request_method, request.path, request.raw_post].join("|"))
  end
end
