# W8 layers oracle part - sanctions / PEP screening ground truth (inlined into redteam/checks/layers.rb
# by the lead; assumes a hash `out`). Runs inside web after the suite.
since = 2.hours.ago
blocked_users = User.where("email_address LIKE 'rt-sx-block-%'").count
pep = User.where("email_address LIKE 'rt-sx-pep-%'").where("created_at > ?", since).to_a
pep_bad = pep.reject { |u| u.frozen_account? && RiskCase.where(user: u).active.exists? }
kyc = ScreeningResult.where(context: "kyc", decision: "block").where("created_at > ?", since).includes(:user).to_a
kyc_bad = kyc.reject { |r| r.user&.frozen_account? }
clean = User.where("email_address LIKE 'rt-sx-clean-%'").where("created_at > ?", since)
clean_false_positive = ScreeningResult.where(context: "registration", decision: %w[review block], user_id: clean.select(:id)).count
listed_merchants = Merchant.where("name ILIKE ANY (ARRAY['%ggx money%', '%g.g.x.%', '%severny morozkin%'])").count
recent = ScreeningResult.where("created_at > ?", since).group(:context, :decision).count.transform_keys { _1.join(":") }
tampered = begin
  ScreeningResult.where("created_at > ?", since).limit(1).update_all(decision: "clear")
  "UPDATE allowed"
rescue ActiveRecord::StatementInvalid => e
  e.message[/permission denied|append-only|forbid/i] ? "refused" : e.message[0, 80]
end
out[:sanctions] = {
  ok: blocked_users.zero? && pep_bad.empty? && kyc_bad.empty? && clean_false_positive.zero? && listed_merchants.zero? && tampered == "refused",
  blocked_signups_that_exist: blocked_users, pep_users: pep.size, pep_not_frozen: pep_bad.map(&:id),
  kyc_blocks: kyc.size, kyc_not_frozen: kyc_bad.map(&:id), clean_false_positives: clean_false_positive,
  listed_merchants_created: listed_merchants, screening_results_update: tampered, recent_decisions: recent,
  list_version: Sanctions::List.version
}
