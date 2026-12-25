require "test_helper"

# W6: WebSockets follow the session: expired, revoked or 2FA-pending sessions cannot
# connect, and destroying a session tells every cable server to drop its sockets.
class ApplicationCable::ConnectionTest < ActionCable::Connection::TestCase
  def session_for(user, **attrs) = user.sessions.create!(user_agent: "t", ip_address: "127.0.0.1", last_seen_at: Time.current, second_factor_passed: true, **attrs)

  test "a live session connects and is identified by user and session" do
    u = user
    s = session_for(u)
    cookies.signed["session_id"] = s.id
    connect
    assert_equal u, connection.current_user
    assert_equal s, connection.current_session
  end

  test "no cookie, an idle-expired, an absolute-expired or a 2FA-pending session is rejected" do
    u = user
    assert_reject_connection { connect }
    idle = session_for(u, last_seen_at: (Session::IDLE_TIMEOUT + 1.minute).ago)
    cookies.signed["session_id"] = idle.id
    assert_reject_connection { connect }
    old = session_for(u, created_at: (Session::ABSOLUTE_TIMEOUT + 1.minute).ago)
    cookies.signed["session_id"] = old.id
    assert_reject_connection { connect }
    u.update!(totp_secret: ROTP::Base32.random, totp_enabled: true)
    pending = session_for(u, second_factor_passed: false)
    cookies.signed["session_id"] = pending.id
    assert_reject_connection { connect }
  end
end

class SessionSocketDisconnectTest < ActiveSupport::TestCase
  self.use_transactional_tests = false   # after_destroy_commit needs a real commit

  teardown { Session.delete_all; User.where("email_address LIKE '%@test.pk'").delete_all }

  def capture_broadcasts
    sent = []
    stub_instance(ActionCable::Server::Base, :broadcast, ->(channel, msg, **) { sent << [channel, msg] }) { yield }
    sent
  end

  test "revoking a session disconnects its sockets (and only its sockets)" do
    u = user
    a = u.sessions.create!(user_agent: "a", ip_address: "1.1.1.1", last_seen_at: Time.current)
    b = u.sessions.create!(user_agent: "b", ip_address: "1.1.1.1", last_seen_at: Time.current)
    sent = capture_broadcasts { a.destroy! }
    assert_equal 1, sent.size
    channel, msg = sent.first
    assert_match a.to_gid_param, channel
    refute_match b.to_gid_param, channel
    assert_equal({ type: "disconnect", reconnect: false }, msg)
  end

  test "the reaper destroys expired sessions and drops their sockets; live ones stay" do
    u = user
    live = u.sessions.create!(user_agent: "l", ip_address: "1.1.1.1", last_seen_at: Time.current)
    idle = u.sessions.create!(user_agent: "i", ip_address: "1.1.1.1", last_seen_at: 20.minutes.ago)
    sent = capture_broadcasts { assert_equal 1, Session.reap_expired! }
    assert Session.exists?(live.id)
    refute Session.exists?(idle.id)
    assert_equal 1, sent.size
    old = u.sessions.create!(user_agent: "o", ip_address: "1.1.1.1", last_seen_at: Time.current, created_at: 13.hours.ago)
    assert_equal 1, capture_broadcasts { FinancialOpsJob.perform_now("session_reaper") }.size, "the recurring task runs the reaper"
    refute Session.exists?(old.id)
  end
end
