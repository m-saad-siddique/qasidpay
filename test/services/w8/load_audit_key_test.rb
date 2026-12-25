require "test_helper"

# W8 load: a cold worker whose first vault call fails (fresh boot while the vault/network is briefly
# away) retries the audit MAC key a bounded number of times before LedgerAudit.record! fails open.
class W8LoadAuditKeyTest < ActiveSupport::TestCase
  IVARS = %i[@mac_keys @latest @latest_at @fail_until].freeze
  setup { @saved = IVARS.to_h { [_1, LedgerAudit.instance_variable_get(_1)] }; IVARS.each { LedgerAudit.instance_variable_set(_1, nil) } }
  teardown { @saved.each { |k, v| LedgerAudit.instance_variable_set(k, v) } }

  test "two vault failures then success: the key is derived, no fail-open" do
    calls = 0
    stub_singleton(LedgerAudit, :sleep, ->(_s) {}) do
      stub_singleton(LedgerAudit, :derive_mac_key, ->(_v) { (calls += 1) < 3 ? raise(SecureBoot::Vault::Error, "connection refused") : [7, "k" * 32] }) do
        assert_equal [7, "k" * 32], LedgerAudit.mac_key
      end
    end
    assert_equal 3, calls
  end

  test "still failing after the bounded retries: raises (record! fails open and logs), and caches the failure for 30 s" do
    calls = 0
    stub_singleton(LedgerAudit, :sleep, ->(_s) {}) do
      stub_singleton(LedgerAudit, :derive_mac_key, ->(_v) { calls += 1; raise SecureBoot::Vault::Error, "down" }) do
        assert_raises(SecureBoot::Vault::Error) { LedgerAudit.mac_key }
        assert_equal LedgerAudit::MAC_KEY_TRIES, calls
        assert_raises(SecureBoot::Vault::Error) { LedgerAudit.mac_key }   # cached failure: no new vault calls
        assert_equal LedgerAudit::MAC_KEY_TRIES, calls
      end
    end
  end
end
