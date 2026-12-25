module Api
  module V1
    module Mobile
      class NotificationsController < BaseController
        def index
          rel = @user.notifications
          key = ["mobile-notes-v1", @user.id, *rel.pick(Arel.sql("MAX(id)"), Arel.sql("COUNT(*) FILTER (WHERE read_at IS NULL)"), Arel.sql("MAX(read_at)"))]
          return unless render_if_stale?(key)
          rows = rel.order(id: :desc).limit(50)
          render json: { object: "list", unread: key[3].to_i,
                         data: rows.map { { id: _1.id, kind: _1.kind, title: _1.title, body: _1.body, read: _1.read_at.present?, created: _1.created_at.to_i } } }
        end

        def read_all
          n = @user.notifications.unread.update_all(read_at: Time.current)
          render json: { marked: n }
        end
      end
    end
  end
end
