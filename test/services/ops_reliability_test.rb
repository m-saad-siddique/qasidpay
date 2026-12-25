require "test_helper"

# W1 operational weak spots: bank inbox atomic + reprocessable; settlement atomic +
# stuck-batch watchdog.
class OpsReliabilityTest < ActiveSupport::TestCase
  def inbox(ref, status: "completed", id: "evt_#{SecureRandom.hex(4)}")
    InboundWebhook.create!(provider: "banksim", external_id: id, payload: { "id" => id, "data" => { "external_ref" => ref, "status" => status } })
  end

  test "apply + processed mark are atomic: a failure leaves the row unprocessed and nothing applied" do
    u = user
    BankTransfer.create!(direction: "inbound", mode: "live", status: "pending", amount_minor: 1_000_00, user: u, external_ref: "BNK-A1")
    row = inbox("BNK-A1")
    stub_singleton(BankingService, :apply_bank_status!, ->(**) { raise ActiveRecord::StatementTimeout, "db hiccup" }) do
      assert_equal :error, InboundWebhookProcessor.process!(row.id)
    end
    row.reload
    assert_nil row.processed_at
    assert_equal 1, row.attempts
    assert_match(/StatementTimeout/, row.last_error)
    assert_equal 0, u.wallet.reload.balance_minor

    row.update_columns(updated_at: 1.minute.ago)
    InboundWebhookProcessor.retry_pending!
    assert row.reload.processed_at
    assert_equal 1_000_00, u.wallet.reload.balance_minor
  end

  test "a callback that arrives before we stored the bank's ref is kept and applied later" do
    u = user
    row = inbox("BNK-LATE")
    assert_equal :unknown, InboundWebhookProcessor.process!(row.id)
    assert_nil row.reload.processed_at
    BankTransfer.create!(direction: "inbound", mode: "live", status: "pending", amount_minor: 500_00, user: u, external_ref: "BNK-LATE")
    row.update_columns(updated_at: 1.minute.ago)
    InboundWebhookProcessor.retry_pending!
    assert row.reload.processed_at
    assert_equal 500_00, u.wallet.reload.balance_minor
  end

  test "two workers retrying the same row apply it once (SKIP LOCKED + idempotent apply)" do
    u = user
    BankTransfer.create!(direction: "inbound", mode: "live", status: "pending", amount_minor: 700_00, user: u, external_ref: "BNK-R2")
    row = inbox("BNK-R2")
    2.times { InboundWebhookProcessor.process!(row.id) }
    assert_equal 700_00, u.wallet.reload.balance_minor
    assert_equal 1, JournalEntry.where(reference: "bank:#{BankTransfer.find_by!(external_ref: 'BNK-R2').public_id}:complete").count
  end

  test "rows that keep failing raise one ops alert" do
    row = inbox("BNK-NEVER")
    row.update_columns(attempts: InboundWebhookProcessor::MAX_ATTEMPTS)
    2.times { InboundWebhookProcessor.alert_stuck! }
    assert_equal 1, RiskAlert.where(rule: "bank_inbox_stuck").count
  end

  test "signed bank callback through the controller is stored even when applying fails" do
    body = { id: "evt_ctl_#{SecureRandom.hex(3)}", data: { external_ref: "BNK-NOPE", status: "completed" } }.to_json
    t = Time.now.to_i
    sig = OpenSSL::HMAC.hexdigest("SHA256", BankClient.webhook_secrets.first, "#{t}.#{body}")
    session = ActionDispatch::Integration::Session.new(Rails.application)
    session.post "/webhooks/bank", params: body, headers: { "CONTENT_TYPE" => "application/json", "X-Bank-Signature" => "t=#{t},v1=#{sig}" }
    assert_equal 200, session.response.status
    assert InboundWebhook.where(processed_at: nil).exists?(external_id: JSON.parse(body)["id"])
  end

  # ---- settlement ----
  def paying_merchant(amount = 5_000_00)
    m = merchant
    Ledger.post!(kind: "payment", mode: "live", reference: "seed-pay:#{SecureRandom.hex(4)}",
                 lines: [Ledger.debit(Account.system!("bank:trust", "live"), amount), Ledger.credit(m.pending_account("live"), amount)])
    m
  end

  test "settlement batch and payout start commit together: if the payout fails, no batch is left behind" do
    m = paying_merchant
    stub_singleton(BankingService, :start_payout!, ->(**) { raise BankingService::Error, "Not enough balance" }) do
      SettlementService.run!(mode: "live")
    end
    assert_nil SettlementBatch.find_by(merchant: m)
    assert RiskAlert.exists?(rule: "settlement_failed")
    batch = SettlementService.run!(mode: "live").find { _1.merchant_id == m.id }   # next run works
    assert_equal "paying", batch.status
    assert batch.bank_transfer
    assert_equal 5_000_00, batch.bank_transfer.amount_minor
  end

  test "a crash after the ledger reservation rolls the reservation back too" do
    m = paying_merchant
    stub_instance(SettlementBatch, :update!, ->(*) { raise ActiveRecord::StatementInvalid, "boom" }) do
      assert_raises(ActiveRecord::StatementInvalid) { SettlementService.run!(mode: "live") }
    end
    assert_nil SettlementBatch.find_by(merchant: m)
    assert_equal 0, BankTransfer.where(merchant: m).count
    assert_equal 5_000_00, m.pending_account("live").current_balance_minor
  end

  test "watchdog heals batches whose payout already finished and alerts on truly stuck ones" do
    m = paying_merchant
    batch = SettlementService.run!(mode: "live").find { _1.merchant_id == m.id }
    bt = batch.bank_transfer
    bt.update_columns(external_ref: "BNK-WD")
    # the bank said "completed" but the batch row missed it
    BankingService.apply_bank_status!(external_ref: "BNK-WD", status: "completed")
    batch.update_columns(status: "paying", updated_at: 2.hours.ago)
    assert_equal [[batch.id, :healed]], SettlementService.watchdog!
    assert_equal "paid", batch.reload.status

    m2 = paying_merchant
    stuck = SettlementService.run!(mode: "live").find { _1.merchant_id == m2.id }
    stuck.update_columns(updated_at: 2.hours.ago)
    assert_equal [[stuck.id, :alerted]], SettlementService.watchdog!
    SettlementService.watchdog!
    assert_equal 1, RiskAlert.where(rule: "settlement_stuck").count
  end

  test "ledger verifier flags a batch that lost its payout link" do
    m = paying_merchant
    SettlementBatch.create!(merchant: m, mode: "test", business_date: Date.current, net_minor: 1, status: "paying")
    r = LedgerVerifier.call(mode: "test")
    refute r.checks[:settlement_batches_linked]
  end
end
