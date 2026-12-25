class Session < ApplicationRecord
  belongs_to :user
  belongs_to :device, optional: true

  # NIST SP 800-63B-4 sec. 2.2.3 (AAL2): reauthenticate after <= 1 h idle and <= 24 h overall;
  # we are stricter, as payment apps usually are.
  IDLE_TIMEOUT     = 15.minutes
  ABSOLUTE_TIMEOUT = 12.hours
  STEP_UP_TTL      = 2.minutes

  # W6: revoking/expiring a session also closes its open WebSockets (see ApplicationCable::Connection).
  after_destroy_commit :disconnect_sockets

  scope :live, -> { where("created_at > ?", ABSOLUTE_TIMEOUT.ago).where("last_seen_at IS NULL OR last_seen_at > ?", IDLE_TIMEOUT.ago) }

  def expired?
    (last_seen_at && last_seen_at < IDLE_TIMEOUT.ago) || created_at < ABSOLUTE_TIMEOUT.ago
  end

  def touch_seen!
    update_column(:last_seen_at, Time.current) if last_seen_at.nil? || last_seen_at < 1.minute.ago
  end

  # ---- step-up: a one-time grant bound to ONE action (amount + payee + purpose) ----
  def grant_step_up!(digest)
    update_columns(step_up_digest: digest, step_up_expires_at: STEP_UP_TTL.from_now, step_up_challenge: nil)
  end

  # Atomic compare-and-clear in the database: two parallel requests cannot both use
  # the same grant, and replaying an old cookie cannot bring it back.
  def consume_step_up!(digest)
    Session.where(id:, step_up_digest: digest).where("step_up_expires_at > ?", Time.current)
           .update_all(step_up_digest: nil, step_up_expires_at: nil) == 1
  end

  def strong? = second_factor_passed

  scope :expired, -> { where("created_at <= ?", ABSOLUTE_TIMEOUT.ago).or(where("last_seen_at <= ?", IDLE_TIMEOUT.ago)) }

  # Destroys expired sessions one by one (callbacks: socket disconnect). Returns the count.
  def self.reap_expired!(limit: 1_000)
    expired.limit(limit).to_a.each(&:destroy).size
  end

  def disconnect_sockets
    ActionCable.server.remote_connections.where(current_user: user, current_session: self).disconnect(reconnect: false)
  rescue StandardError => e   # a pubsub hiccup must never block a sign-out
    Rails.logger.warn("[cable] disconnect for session #{id} failed: #{e.class}")
  end
end
