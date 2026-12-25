require "test_helper"

# W8 load (chaos drill): while PgBouncer was down the API answered HTTP 500 "internal_error".
# A database that is briefly unreachable is a 503 + Retry-After (retryable), in the API's error shape.
class W8LoadApiErrorsTest < ActionDispatch::IntegrationTest
  module DbDown
    mattr_accessor :on, default: false
    mattr_accessor :error, default: ActiveRecord::ConnectionNotEstablished
    def show
      raise DbDown.error, "connection to server at \"10.0.0.1\", port 6432 failed: Connection refused" if DbDown.on
      super
    end
  end
  Api::V1::BalancesController.prepend(DbDown)

  setup do
    @saved_detail = Rails.application.env_config["action_dispatch.show_detailed_exceptions"]
    Rails.application.env_config["action_dispatch.show_detailed_exceptions"] = false   # as in production
    @h = { "Authorization" => "Bearer #{user.sessions.create!(ip_address: "t", user_agent: "t", last_seen_at: Time.current).signed_id(purpose: :api, expires_in: 1.hour)}" }
  end
  teardown { DbDown.on = false; DbDown.error = ActiveRecord::ConnectionNotEstablished; Rails.application.env_config["action_dispatch.show_detailed_exceptions"] = @saved_detail }

  test "database unreachable -> 503 with Retry-After, API error shape, no internals" do
    DbDown.on = true
    get api_v1_balance_path(mode: "test"), headers: @h
    assert_response :service_unavailable
    assert_equal "1", response.headers["retry-after"]
    assert_equal "service_unavailable", JSON.parse(response.body).dig("error", "code")
    refute_match(/6432|10\.0\.0\.1|ConnectionNotEstablished/, response.body)
    DbDown.on = false
    get api_v1_balance_path(mode: "test"), headers: @h
    assert_response :ok
  end

  # chaos2: "could not translate host name pgbouncer" while its container restarted was a 500
  # (rescue_responses matches the exact class name, not ancestors)
  test "every database connection error class is a 503, not a 500" do
    [ActiveRecord::DatabaseConnectionError, ActiveRecord::ConnectionFailed, ActiveRecord::ConnectionTimeoutError,
     ActiveRecord::ExclusiveConnectionTimeoutError].each do |klass|
      DbDown.on, DbDown.error = true, klass
      get api_v1_balance_path(mode: "test"), headers: @h
      assert_response :service_unavailable, klass.name
      assert_equal "1", response.headers["retry-after"], klass.name
    end
  end
end
