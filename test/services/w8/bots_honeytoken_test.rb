require "test_helper"

# W8 bots: honeytokens (fake keys / logins / payees / cards) and canary ledger accounts.
class W8BotsHoneytokenTest < ActiveSupport::TestCase
  teardown { BotGuard.reset! }   # no counters / IP blocks leak into later tests
  setup do
    BotGuard.reset!
    Honeytoken.plant_defaults!
  end

  test "plant_defaults! is idempotent and stores digests only" do
    n = Honeytoken.count
    Honeytoken.plant_defaults!
    assert_equal n, Honeytoken.count
    refute Honeytoken.where(token_digest: Honeytoken.docs_api_key).exists?
    assert Honeytoken.where(kind: "api_key", token_digest: Honeytoken.digest(Honeytoken.env_example_key)).exists?
    assert_match(/\Ask_live_[a-z0-9]{32}\z/, Honeytoken.docs_api_key)
    assert_equal 16, Honeytoken.decoy_pan.length
  end

  test "a tripped honeytoken alarms (ops alert + audit), counts the hit and blocks the source" do
    tok = Honeytoken.check("api_key", Honeytoken.env_example_key, ip: "203.0.113.9", detail: "GET /api/v1/balance")
    assert tok
    assert_equal 1, tok.reload.hits_count
    assert RiskAlert.where(rule: "honeytoken").where("details->>'key' = ?", "#{tok.id}:203.0.113.9").exists?
    assert AuditLog.exists?(action: "security.honeytoken_tripped")
    assert BotGuard.with_enforcement { BotGuard.blocked?("203.0.113.9") }
    refute BotGuard.with_enforcement { BotGuard.blocked?("203.0.113.10") }
    refute BotGuard.blocked?("203.0.113.9"), "enforcement off (test env default): no IP is refused"
    assert_nil Honeytoken.check("api_key", "sk_live_#{'a' * 32}", ip: "203.0.113.11")
  end

  test "sending money to a decoy payee is refused as 'not found' and alarms" do
    s = user("Probe")
    fund(s, 10_000_00)
    decoy = User.find_by!(email_address: Honeytoken::DECOY_PAYEES.keys.first)
    Honeytoken.instance_variable_set(:@payee_ids, nil)
    err = assert_raises(TransfersService::Rejected) { TransfersService.send_money!(sender: s, recipient_handle: decoy.email_address, amount_minor: 100_00) }
    assert_equal "recipient_not_found", err.code
    assert RiskAlert.where(rule: "honeytoken").exists?
    assert_equal 0, decoy.wallet("live").reload.balance_minor
  end

  test "canary account: any posting is recorded by the DB trigger, alarmed by the sweep, and fails the verifier until acknowledged" do
    CanaryAccount.plant!(modes: ["test"])
    canary = Account.find_by!(code: "suspense:recovery:test")
    other = Account.find_by!(code: "staff:float:test")
    assert LedgerVerifier.call(mode: "test").checks[:canary_accounts]
    Ledger.post!(kind: "adjust", mode: "test", reference: "insider:#{SecureRandom.hex(4)}", lines: [Ledger.debit(canary, 1_00), Ledger.credit(other, 1_00)])
    assert_equal 2, CanaryHit.count
    refute LedgerVerifier.call(mode: "test").checks[:canary_accounts]
    assert_equal 2, CanaryAccount.sweep!
    assert RiskAlert.where(rule: "canary_posting").count >= 2
    assert_equal 0, CanaryAccount.sweep!   # alerted once
    ops = user("Ops")
    CanaryHit.find_each { _1.acknowledge!(by: ops, note: "drill") }
    assert LedgerVerifier.call(mode: "test").checks[:canary_accounts]
  end

  test "canary hits are evidence: they cannot be deleted or rewritten" do
    CanaryAccount.plant!(modes: ["test"])
    a = Account.find_by!(code: "suspense:recovery:test")
    b = Account.find_by!(code: "fx:rounding_reserve:test")
    Ledger.post!(kind: "adjust", mode: "test", reference: "insider:#{SecureRandom.hex(4)}", lines: [Ledger.debit(a, 1_00), Ledger.credit(b, 1_00)])
    hit = CanaryHit.first
    state = -> { ActiveRecord::Base.connection.select_rows("SELECT tgenabled FROM pg_trigger WHERE tgname = 'canary_hits_guard'").inspect +
                 " hits=#{CanaryHit.where(id: hit.id).count} txn=#{ActiveRecord::Base.connection.open_transactions}" }
    before = state.call
    assert_raises(ActiveRecord::StatementInvalid, "trigger #{before} -> #{state.call}") { CanaryHit.transaction(requires_new: true) { hit.delete } }
    assert_raises(ActiveRecord::StatementInvalid) { CanaryHit.transaction(requires_new: true) { hit.update_columns(posting_id: 1) } }
  end

  test "postings to ordinary accounts never create canary hits" do
    CanaryAccount.plant!(modes: ["test"])
    fund(user("Normal"), 1_000_00, mode: "test")
    assert_equal 0, CanaryHit.count
  end
end
