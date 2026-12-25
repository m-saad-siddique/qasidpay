require "test_helper"

class KeyRotationTest < ActiveSupport::TestCase
  # ---- Active Record Encryption: previous keys + re-encrypt ----
  test "after a primary-key rotation old rows still decrypt, and re-encrypt moves them to the new key" do
    cfg = ActiveRecord::Encryption.config
    old_keys = cfg.primary_key
    old_key = Array(old_keys).last
    new_key = SecureRandom.hex(32)
    u = user
    u.update!(totp_secret: "JBSWY3DPEHPK3PXP")
    old_cipher = u.ciphertext_for(:totp_secret)

    with_primary_keys([old_key, new_key]) do               # rotated: new key encrypts, old still decrypts
      assert_equal "JBSWY3DPEHPK3PXP", User.find(u.id).totp_secret
      KeyRotation.reencrypt_all!
      refute_equal old_cipher, User.find(u.id).ciphertext_for(:totp_secret)
    end
    with_primary_keys([new_key]) do                         # old key retired: data still readable
      assert_equal "JBSWY3DPEHPK3PXP", User.find(u.id).totp_secret
    end
    with_primary_keys([old_key]) do                         # ...and really is under the new key now
      assert_raises(ActiveRecord::Encryption::Errors::Decryption) { User.find(u.id).totp_secret }
    end
  end

  def with_primary_keys(keys)
    provider = ActiveRecord::Encryption::DerivedSecretKeyProvider.new(keys)
    ActiveRecord::Encryption.with_encryption_context(key_provider: provider) { yield }
  end

  # ---- merchant webhook secret: dual signature during the overlap ----
  test "rotating a webhook secret signs with new AND old during the overlap, then only new" do
    m = merchant
    SafeHttp.resolver = ->(_h) { ["93.184.216.34"] }
    ep = m.webhook_endpoints.create!(mode: "live", url: "https://hooks.example/x")
    SafeHttp.resolver = nil
    old = ep.secret
    new = ep.rotate_secret!(overlap: 24.hours)
    body = '{"id":"evt_1"}'
    header = ep.signature_header(body, 1_700_000_000)
    sigs = header.scan(/v1=([0-9a-f]+)/).flatten
    assert_equal 2, sigs.size
    assert_includes sigs, OpenSSL::HMAC.hexdigest("SHA256", new, "1700000000.#{body}")
    assert_includes sigs, OpenSSL::HMAC.hexdigest("SHA256", old, "1700000000.#{body}")

    travel 25.hours do
      assert_equal 1, ep.reload.signature_header(body).scan("v1=").size
    end
    ep.rotate_secret!(overlap: 0.hours)
    assert_equal 1, ep.signature_header(body).scan("v1=").size
  end

  # ---- bank callback secret: previous secret accepted during rotation ----
  test "bank callbacks signed with the previous secret are accepted only while it is configured" do
    body = '{"id":"evt_x"}'
    t = Time.now.to_i
    sign = ->(s) { "t=#{t},v1=#{OpenSSL::HMAC.hexdigest('SHA256', s, "#{t}.#{body}")}" }
    stub_singleton(BankClient, :webhook_secrets, -> { %w[whsec_new whsec_old] }) do
      assert BankClient.valid_signature?(sign.("whsec_old"), body)
      assert BankClient.valid_signature?(sign.("whsec_new"), body)
    end
    stub_singleton(BankClient, :webhook_secrets, -> { %w[whsec_new] }) do
      refute BankClient.valid_signature?(sign.("whsec_old"), body)
    end
  end

  # ---- API key roll ----
  test "rolling an API key issues a new one; the old one works until it expires" do
    m = merchant
    old, old_raw = ApiKey.issue!(merchant: m, mode: "test")
    new, new_raw = old.roll!(expires_in: 2.hours)
    assert_equal new, old.reload.rolled_to
    assert_equal old, ApiKey.authenticate(old_raw)
    assert_equal new, ApiKey.authenticate(new_raw)
    assert_equal "expiring", old.status
    travel 3.hours do
      assert_nil ApiKey.authenticate(old_raw)
      assert_equal new, ApiKey.authenticate(new_raw)
      assert_equal "expired", old.reload.status
    end
  end

  test "roll with zero hours kills the old key immediately; a revoked key cannot be rolled" do
    m = merchant
    old, old_raw = ApiKey.issue!(merchant: m, mode: "live")
    old.roll!(expires_in: 0.hours)
    assert_nil ApiKey.authenticate(old_raw)
    k, _ = ApiKey.issue!(merchant: m, mode: "live")
    k.revoke!
    assert_raises(ActiveRecord::RecordInvalid) { k.roll! }
  end
end
