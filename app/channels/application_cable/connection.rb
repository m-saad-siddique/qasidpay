module ApplicationCable
  # W6: a WebSocket is only as good as the session behind it.
  #   * connect: the session must exist, be unexpired (idle 15 min / absolute 12 h) and have
  #     passed 2FA when the user has 2FA - the same rules as Authentication#require_authentication.
  #   * identified by the SESSION (not only the user), so a revoked or expired session's
  #     sockets can be dropped: Session#after_destroy_commit calls
  #     ActionCable.server.remote_connections.where(current_user:, current_session:).disconnect, and
  #     FinancialOpsJob "session_reaper" (every minute) destroys sessions that expired while
  #     their socket stayed open (a socket never refreshes last_seen_at).
  class Connection < ActionCable::Connection::Base
    identified_by :current_user, :current_session

    def connect
      s = find_live_session or reject_unauthorized_connection
      self.current_session = s
      self.current_user = s.user
    end

    private
      def find_live_session
        s = Session.includes(:user).find_by(id: cookies.signed[:session_id]) or return
        return if s.expired?
        return if s.user.totp_enabled && !s.second_factor_passed
        s
      end
  end
end
