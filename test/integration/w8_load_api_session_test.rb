require "test_helper"

# W8 load finding: API bearer sessions never refreshed last_seen_at, so an API token died 15 min
# (Session::IDLE_TIMEOUT) after it was issued even while it was used every second.
class W8LoadApiSessionTest < ActionDispatch::IntegrationTest
  setup do
    @u = user
    fund(@u, 1_000_00, mode: "test")
    @s = @u.sessions.create!(ip_address: "t", user_agent: "t", last_seen_at: Time.current)
    @h = { "Authorization" => "Bearer #{@s.signed_id(purpose: :api, expires_in: Session::ABSOLUTE_TIMEOUT)}" }
  end

  test "a token that is in use keeps working past the idle timeout" do
    6.times do   # one call every 5 minutes for 30 minutes
      travel 5.minutes
      get api_v1_balance_path(mode: "test"), headers: @h
      assert_response :ok
    end
    assert_in_delta Time.current, @s.reload.last_seen_at, 2.seconds
  end

  test "an unused token still idles out after 15 minutes, and the absolute limit still holds" do
    travel 16.minutes
    get api_v1_balance_path(mode: "test"), headers: @h
    assert_response :unauthorized
    s2 = @u.sessions.create!(ip_address: "t", user_agent: "t", last_seen_at: Time.current)
    h2 = { "Authorization" => "Bearer #{s2.signed_id(purpose: :api, expires_in: 13.hours)}" }
    (Session::ABSOLUTE_TIMEOUT / 10.minutes).to_i.times { travel 10.minutes; get api_v1_balance_path(mode: "test"), headers: h2 }
    travel 10.minutes
    get api_v1_balance_path(mode: "test"), headers: h2
    assert_response :unauthorized
  end
end
