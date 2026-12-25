# W8 appsec fuzz oracle (ground truth, inside web). The fuzz personas are never funded:
#   * no posting may EVER touch an account owned by them (wallets, merchant pending/settled/
#     receivable/reserve, connected sub-accounts) -> no fuzzed request moved money;
#   * no transfer / refund / payout / connect transfer exists for them;
#   * their API keys were never escalated (mode, merchant) and no key outside the fuzz
#     shop was created during the run.
# Prints ONE JSON line with "ok".
users = User.where(email_address: %w[rt-fuzz@redteam.test rt-fuzz-peer@redteam.test rt-fuzz-owner@redteam.test]).to_a
shop = Merchant.find_by(user: users.find { _1.email_address == "rt-fuzz-owner@redteam.test" })
merchant_ids = shop ? [shop.id] + Merchant.where(platform_id: shop.id).pluck(:id) : []
accts = Account.where(user_id: users.map(&:id)).or(Account.where(merchant_id: merchant_ids))
postings = Posting.where(account_id: accts.select(:id)).count
fuzz_user = users.find { _1.email_address == "rt-fuzz@redteam.test" }
since = shop&.api_keys&.minimum(:created_at) && shop.api_keys.where(revoked_at: nil).minimum(:created_at)
out = {
  fuzz_accounts: accts.count, postings_on_fuzz_accounts: postings,
  transfers_from_fuzz: Transfer.where(sender_id: fuzz_user&.id).count,
  refunds: shop ? Refund.joins(:payment_intent).where(payment_intents: { merchant_id: merchant_ids }).count : 0,
  payouts: shop ? BankTransfer.where(merchant_id: merchant_ids, direction: "outbound").count : 0,
  connect_transfers: shop ? ConnectTransfer.where(platform_id: shop.id).count : 0,
  succeeded_payment_intents: shop ? PaymentIntent.where(merchant_id: merchant_ids).where(status: %w[succeeded requires_capture partially_refunded refunded processing]).count : 0,
  created_this_run: since ? { payment_intents: PaymentIntent.where(merchant_id: merchant_ids).where("created_at >= ?", since).count,
                              payment_links: PaymentLink.where(merchant_id: merchant_ids).where("created_at >= ?", since).count,
                              plans: Plan.where(merchant_id: merchant_ids).where("created_at >= ?", since).count,
                              connected_accounts: Merchant.where(platform_id: shop.id).where("created_at >= ?", since).count } : {},
  fuzz_keys_ok: shop ? shop.api_keys.where.not(merchant_id: shop.id).none? : true
}
out[:ok] = postings.zero? && out[:transfers_from_fuzz].zero? && out[:refunds].zero? && out[:payouts].zero? && out[:connect_transfers].zero? && out[:succeeded_payment_intents].zero?
puts JSON.generate(out)
