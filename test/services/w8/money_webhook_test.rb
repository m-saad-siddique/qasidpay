require "test_helper"

# W8 money red team: bank callback signatures (redteam wh-01..10). Secret rotation is
# tested here with stubbed secrets - rotating the real vault secret is a W1 runbook step.
class W8MoneyWebhookTest < ActiveSupport::TestCase
  def sig(secret, body, t = Time.now.to_i) = "t=#{t},v1=#{OpenSSL::HMAC.hexdigest('SHA256', secret, "#{t}.#{body}")}"
  BODY = '{"id":"evt_1","data":{"external_ref":"x","status":"completed"}}'

  def with_secrets(list)
    orig = BankClient.method(:webhook_secrets)
    BankClient.define_singleton_method(:webhook_secrets) { list }
    yield
  ensure
    BankClient.define_singleton_method(:webhook_secrets, orig)
  end

  test "during the overlap window both secrets verify; after retirement the previous one is refused" do
    with_secrets(%w[whsec_new whsec_old]) do
      assert BankClient.valid_signature?(sig("whsec_new", BODY), BODY)
      assert BankClient.valid_signature?(sig("whsec_old", BODY), BODY)
    end
    with_secrets(%w[whsec_new]) do
      assert BankClient.valid_signature?(sig("whsec_new", BODY), BODY)
      refute BankClient.valid_signature?(sig("whsec_old", BODY), BODY), "retired secret must stop working"
    end
  end

  test "old or future timestamps, tampered bodies and header tricks are refused" do
    with_secrets(%w[whsec_new]) do
      refute BankClient.valid_signature?(sig("whsec_new", BODY, Time.now.to_i - 301), BODY)
      refute BankClient.valid_signature?(sig("whsec_new", BODY, Time.now.to_i + 301), BODY)
      refute BankClient.valid_signature?(sig("whsec_new", BODY), BODY.sub("completed", "failed"))
      refute BankClient.valid_signature?(sig("whsec_new", BODY), "#{BODY} ")
      good = sig("whsec_new", BODY)
      refute BankClient.valid_signature?(good.sub("v1=", "v0="), BODY)
      refute BankClient.valid_signature?("t=#{Time.now.to_i},v1=", BODY)
      refute BankClient.valid_signature?(nil, BODY)
      refute BankClient.valid_signature?("t=1,#{good}", BODY), "the first t= is the one that is signed and checked"
    end
  end

  test "a top-up callback credits once, whatever arrives after it" do
    u = user
    bt = BankTransfer.create!(direction: "inbound", mode: "test", status: "pending", amount_minor: 1_000_00, user: u, iban_masked: "x", external_ref: "rt_#{SecureRandom.hex(4)}")
    assert_equal :applied, BankingService.apply_bank_status!(external_ref: bt.external_ref, status: "completed")
    assert_equal :already_final, BankingService.apply_bank_status!(external_ref: bt.external_ref, status: "completed")
    assert_equal :already_final, BankingService.apply_bank_status!(external_ref: bt.external_ref, status: "failed")
    assert_equal 1_000_00, u.wallet("test").reload.balance_minor
  end
end
