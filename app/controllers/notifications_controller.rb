class NotificationsController < ApplicationController
  def index = (@notifications = current_user.notifications.order(id: :desc).limit(50))

  def read_all
    current_user.notifications.unread.update_all(read_at: Time.current)
    redirect_to notifications_path
  end
end
