# Benchmark finding (hot_merchant.js): every payment locked the merchant's pending
# row -> 1.7 s median at ~110 payments/s. Merchant pending accounts become "hot":
# balance computed from postings, credits take no lock. Cached column zeroed so it
# can never be read by mistake.
class MakeMerchantPendingHot < ActiveRecord::Migration[8.1]
  def up
    execute "UPDATE accounts SET track_balance = false, balance_minor = 0 WHERE code LIKE 'merchant:%:pending:%'"
  end

  def down
    execute <<~SQL
      UPDATE accounts a SET track_balance = true, balance_minor = COALESCE((
        SELECT SUM(CASE WHEN p.direction = 'credit' THEN p.amount_minor ELSE -p.amount_minor END)
          FROM postings p WHERE p.account_id = a.id), 0)
       WHERE code LIKE 'merchant:%:pending:%'
    SQL
  end
end
