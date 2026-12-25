require "test_helper"

# W6: PWA, structured events, account closure + crypto-shredding (end to end).
class W6PlatformTest < ActionDispatch::IntegrationTest
  test "PWA: manifest and service worker are served, installable, and the worker never caches money" do
    get "/manifest.json"
    assert_response :success
    m = JSON.parse(response.body)
    assert_equal "standalone", m["display"]
    assert(m["icons"].any? { _1["sizes"] == "512x512" && _1["purpose"] == "maskable" })
    assert(m["icons"].any? { _1["sizes"] == "192x192" })
    get "/service-worker.js"
    assert_response :success
    assert_match "javascript", response.media_type
    assert_match 'OFFLINE = "/offline.html"', response.body
    refute_match(/cache\.put|caches\.open\([^)]*\)\.then\(\(c\) => c\.put/, response.body, "nothing but the precache is ever written")
    get new_session_path
    assert_select "link[rel=manifest][href='/manifest.json']"
    assert_select "body[data-controller~=pwa]"
  end

  test "two sign-ups without a CNIC both work (empty fields are stored as NULL, not as one encrypted empty string)" do
    2.times do |i|
      post registration_path, params: { user: { full_name: "No Cnic #{i}", email_address: "nocnic#{i}@test.pk", phone: "", cnic: "", password: "long enough password" } }
      assert_redirected_to wallet_path
      delete session_path
    end
    assert_equal 2, User.where(email_address: %w[nocnic0@test.pk nocnic1@test.pk], cnic: nil, phone: nil).count
  end

  test "account closure: blocked with money left; then closed, signed out, cannot sign in; shredding after retention" do
    u = user
    fund(u, 50_00)
    k = nil
    stub_bank do
      u.update!(kyc_tier: 1)
      k = KycService.submit!(user: u, params: { full_name: u.full_name, cnic: "35202-1111111-1", date_of_birth: "1990-01-01", address: "House 1, Lahore" })
    end
    assert_nil k.read_attribute(:address), "identity is not in the plain columns"
    assert k.reload.pii_sealed.start_with?("v1:")
    assert_equal "House 1, Lahore", KycApplication.find(k.id).address

    post session_path, params: { email_address: u.email_address, password: "correct horse battery" }
    post account_closure_path, params: { password: "correct horse battery" }
    assert_redirected_to security_path
    assert_match "balance", flash[:alert]

    other = user
    TransfersService.send_money!(sender: u, recipient_handle: other.email_address, amount_minor: 50_00)
    post account_closure_path, params: { password: "wrong" }
    assert_match "password", flash[:alert]
    post account_closure_path, params: { password: "correct horse battery" }
    assert_redirected_to new_session_path
    assert u.reload.closed?
    get wallet_path
    assert_redirected_to new_session_path
    post session_path, params: { email_address: u.email_address, password: "correct horse battery" }
    assert_match "closed", flash[:alert]

    assert_equal 0, AccountClosureService.shred_due!, "nothing before the retention period"
    travel AccountClosureService::RETENTION + 1.day do
      assert_equal 1, AccountClosureService.shred_due!
    end
    u.reload
    assert u.pii_shredded_at
    assert_nil u.pii_key_wrapped
    assert_equal "Closed customer", u.full_name
    k = KycApplication.find(k.id)
    assert k.pii_sealed.present?, "the ciphertext may stay (e.g. in backups) - it is unreadable"
    assert_nil k.address
    assert_nil k.cnic
    assert_raises(PiiVault::Shredded) { PiiVault.open(u, "kyc:#{k.public_id}", k.pii_sealed) }
    r = LedgerVerifier.call(mode: "live")
    %i[trial_balance balances safeguarding entry_hashes].each { |c| assert r.checks[c], "#{c}: #{r.problems}" }
    assert_equal 0, u.wallet("live").reload.balance_minor
  end

  private

  def stub_bank(&)
    stub_singleton(BankClient, :post, ->(*_, **_) { { "found" => true, "score" => 95, "ref" => "NADRA-T" } }, &)
  end
end

class StructuredEventsTest < ActiveSupport::TestCase
  self.use_transactional_tests = false   # real commits / rollbacks decide whether an event is emitted
  class Sink
    attr_reader :events
    def initialize = @events = []
    def emit(e) = @events << e
  end

  setup { Rails.event.subscribe(@sink = Sink.new) }
  teardown { Rails.event.unsubscribe(@sink) }

  test "events are emitted after commit and never for rolled-back work" do
    ActiveRecord::Base.transaction do
      ActiveRecord::Base.connection.execute("SELECT 1")
      StructuredEvents.emit("w6.test", n: 1)
      assert_empty @sink.events, "not before commit"
    end
    assert_equal ["w6.test"], @sink.events.map { _1[:name] }
    ActiveRecord::Base.transaction do
      ActiveRecord::Base.connection.execute("SELECT 1")
      StructuredEvents.emit("w6.rolled_back")
      raise ActiveRecord::Rollback
    end
    assert_equal ["w6.test"], @sink.events.map { _1[:name] }
  end

  test "the JSON subscriber writes one line with name, payload and context" do
    Rails.event.set_context(request_id: "req-1")
    StructuredEvents.emit("ledger.entry_posted", kind: "topup", reference: "r1", debits: { "PKR" => 100 })
    io = StringIO.new
    StructuredEvents::JsonLogSubscriber.new(io).emit(@sink.events.last)
    j = JSON.parse(io.string)
    assert_equal ["ledger.entry_posted", "topup", "req-1"], [j["event"], j["kind"], j.dig("ctx", "request_id")]
  ensure
    Rails.event.clear_context
  end
end

class StructuredEventsHookTest < ActiveSupport::TestCase
  test "Ledger.post!, payments and audit actions emit events (ids and amounts only, no names)" do
    names = []
    u = user
    stub_singleton(StructuredEvents, :emit, ->(name, **payload) { names << [name, payload] }) do
      fund(u, 10_00)
      AuditLog.record!("security.test", subject: "x", user: u)
    end
    ev = names.find { _1[0] == "ledger.entry_posted" }
    assert_equal({ "PKR" => 10_00 }, ev[1][:debits])
    assert names.any? { _1[0] == "audit.security.test" }
    refute_match u.full_name, names.to_s
  end
end
