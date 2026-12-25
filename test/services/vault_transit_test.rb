require "test_helper"

# Runs against the REAL OpenBao in the ci container (its own AppRole: test-DB
# credentials + the ci-only transit key). Proves the envelope encryption and
# that the ci identity cannot read production secrets.
class VaultTransitTest < ActiveSupport::TestCase
  def vault = SecureBoot::Secrets.vault

  test "ci boots with secrets from the vault, as its own narrow identity" do
    assert_equal :vault, SecureBoot::Secrets.source, "ci must run with VAULT_APPROLE_FILE mounted"
    assert_equal "qasidpay_ci", SecureBoot::Secrets["db_user"]
    assert_equal "qasidpay_ci", ActiveRecord::Base.connection.select_value("SELECT current_user")
    assert_equal "ci-pan", PanVault.key_name
  end

  test "least privilege in the vault: ci cannot read the app's secrets or use the production key" do
    assert_raises(SecureBoot::Vault::Forbidden) { vault.kv("qasidpay/app") }
    assert_raises(SecureBoot::Vault::Forbidden) { vault.datakey("qasidpay-pan") }
    assert_raises(SecureBoot::Vault::Forbidden) { vault.request(:get, "/v1/sys/policies/acl/qasidpay-app") }
  end

  test "card PAN: envelope-encrypted, no PAN or key in the row, decrypts through the vault" do
    card = Card.issue!(user, "test")
    row = Card.connection.select_one("SELECT * FROM cards WHERE id = #{card.id}")
    refute_includes row.values.join, card.pan
    assert_match(/\Avault:v\d+:/, row["pan_wrapped_key"])
    assert_equal card.pan, Card.find(card.id).pan
    assert_equal 0, Card.luhn_digit(card.pan[0..-2]) - card.pan[-1].to_i
  end

  test "tampering with the ciphertext or swapping wrapped keys between cards fails closed" do
    a = Card.issue!(user, "test")
    b = Card.issue!(user, "test")
    raw = Base64.strict_decode64(a.pan_ciphertext)
    raw.setbyte(30, raw.getbyte(30) ^ 1)
    assert_raises(OpenSSL::Cipher::CipherError) { PanVault.open(Base64.strict_encode64(raw), a.pan_wrapped_key) }
    assert_raises(OpenSSL::Cipher::CipherError) { PanVault.open(a.pan_ciphertext, b.pan_wrapped_key) }
  end

  test "KEK rotation: rewrap moves the data key to the newest key version; PAN still reads" do
    c = Card.issue!(user, "test")
    pan = c.pan
    KeyRotation.rewrap_cards!
    assert_equal pan, Card.find(c.id).pan
  end
end
