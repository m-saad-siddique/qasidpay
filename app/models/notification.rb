# In-app notification centre. Pushed live to open pages with a Turbo Stream over
# Action Cable (Solid Cable), so the bell updates without a reload.
class Notification < ApplicationRecord
  belongs_to :user
  scope :unread, -> { where(read_at: nil) }
  # W3: no job per notification. Outbox.push_notifications! (OutboxJob, ~every 100 ms)
  # pushes unpushed rows in batches; a crash before COMMIT just re-pushes them.

  # A/B switch for benchmarks only (OUTBOX_LEGACY_JOBS=1): pre-W3 two broadcast jobs per notification.
  after_create_commit(if: -> { Event::LEGACY_JOBS }) do
    broadcast_prepend_later_to [user, :notifications], target: "notifications-list", partial: "notifications/notification", locals: { notification: self }
    Turbo::StreamsChannel.broadcast_update_later_to [user, :notifications], target: "notifications-count", html: user.notifications.unread.count.to_s
    update_column(:pushed_at, Time.current)
  end

  def self.notify!(user, kind, title, body = nil, url: nil)
    return unless user
    create!(user:, kind:, title: title.to_s[0, 120], body: body.to_s[0, 300].presence, url:, created_at: Time.current)
  end

  def broadcast_prepend!
    broadcast_prepend_to [user, :notifications], target: "notifications-list", partial: "notifications/notification", locals: { notification: self }
  end

  def self.broadcast_unread_count!(user)
    Turbo::StreamsChannel.broadcast_update_to [user, :notifications], target: "notifications-count", html: user.notifications.unread.count.to_s
  end
end
