require "test_helper"

# W3 (for W4 multi-currency): postings and the entry hash carry each account's real
# currency, and an entry must balance per currency.
class LedgerCurrencyTest < ActiveSupport::TestCase
  def usd_account(name, kind: "liability", allow_negative: false)
    Account.create!(code: "#{name}:#{SecureRandom.hex(3)}:live", name:, kind:, mode: "live", currency: "USD", allow_negative:)
  end

  test "postings record the account's currency and the entry hash verifies" do
    src = usd_account("fx:usd", kind: "asset", allow_negative: true)
    dst = usd_account("wallet:usd")
    e = Ledger.post!(kind: "topup", mode: "live", reference: "usd:#{SecureRandom.hex(4)}",
                     lines: [Ledger.debit(src, 10_00), Ledger.credit(dst, 10_00)])
    assert_equal %w[USD USD], e.postings.map(&:currency)
    assert_equal e.entry_hash, e.reload.recomputed_hash
    assert_equal 10_00, dst.reload.balance_minor
  end

  test "PKR entries hash exactly as before (existing history still verifies)" do
    a, b = user, user
    fund(a, 1_000_00)
    e = Ledger.post!(kind: "transfer", mode: "live", reference: "pkr:#{SecureRandom.hex(4)}",
                     lines: [Ledger.debit(a.wallet, 1_00), Ledger.credit(b.wallet, 1_00)])
    lines = [[a.wallet.id, "debit", 1_00, "PKR"], [b.wallet.id, "credit", 1_00, "PKR"]]
    assert_equal JournalEntry.compute_hash(kind: "transfer", mode: "live", reference: e.reference, created_at: e.created_at, lines:), e.entry_hash
  end

  test "an entry must balance in each currency, not just in total" do
    a = user.tap { fund(_1, 1_000_00) }
    usd = usd_account("wallet:usd")
    assert_raises(Ledger::Unbalanced) do
      Ledger.post!(kind: "fx", mode: "live", reference: "bad-fx", lines: [Ledger.debit(a.wallet, 5_00), Ledger.credit(usd, 5_00)])
    end
    fx_pkr = Account.create!(code: "fx:pkr:#{SecureRandom.hex(3)}:live", name: "FX PKR", kind: "asset", mode: "live", allow_negative: true)
    fx_usd = usd_account("fx:usd", kind: "asset", allow_negative: true)
    e = Ledger.post!(kind: "fx", mode: "live", reference: "good-fx:#{SecureRandom.hex(3)}",
                     lines: [Ledger.debit(a.wallet, 280_00), Ledger.credit(fx_pkr, 280_00),
                             Ledger.debit(fx_usd, 1_00), Ledger.credit(usd, 1_00)])
    assert_equal({ "PKR" => 2, "USD" => 2 }, e.postings.group_by(&:currency).transform_values(&:size))
    assert_equal e.entry_hash, e.reload.recomputed_hash
  end
end
