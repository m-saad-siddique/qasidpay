require "test_helper"

class BankCallbackTest < ActiveSupport::TestCase
  test "a top-up is credited exactly once even if the bank reports it three times" do
    u = user
    bt = BankTransfer.create!(direction: "inbound", mode: "live", status: "pending", amount_minor: 5_000_00, user: u, external_ref: "BNK1")
    results = 3.times.map { BankingService.apply_bank_status!(external_ref: "BNK1", status: "completed") }
    assert_equal [:applied, :already_final, :already_final], results
    assert_equal 5_000_00, u.wallet.reload.balance_minor
    assert_equal "completed", bt.reload.status
  end

  test "failed payout is reversed with a new entry, not an edit" do
    u = user
    fund(u, 1_000_00)
    bt = BankingService.start_payout!(source: u.wallet, amount_minor: 400_00, iban: "PK36SCBL0000001123456702", mode: "live", user: u)
    assert_equal 600_00, u.wallet.reload.balance_minor
    bt.update!(external_ref: "BNK2")
    BankingService.apply_bank_status!(external_ref: "BNK2", status: "failed", reason: "account_closed")
    assert_equal 1_000_00, u.wallet.reload.balance_minor
    assert_equal 2, JournalEntry.where("reference LIKE ?", "bank:#{bt.public_id}%").count  # start + reversal
  end

  test "signature check rejects tampering and stale timestamps" do
    body = '{"id":"evt_1"}'
    t = Time.now.to_i
    good = OpenSSL::HMAC.hexdigest("SHA256", BankClient.webhook_secrets.first, "#{t}.#{body}")
    assert BankClient.valid_signature?("t=#{t},v1=#{good}", body)
    refute BankClient.valid_signature?("t=#{t},v1=#{good}", body + " ")
    refute BankClient.valid_signature?("t=#{t - 1000},v1=#{good}", body)
  end
end
