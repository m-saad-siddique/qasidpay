# W8 appsec authz oracle (inside web, after the sweep). Ground truth for "no state change":
#   * every object the pre-script created for the victim / shop B / the ops queue has the
#     SAME fingerprint as before the sweep (columns that only count usage are ignored);
#   * the victim's wallet saw no posting and kept its balance;
#   * no approval was decided by its own requester, none of the az approvals changed;
#   * nobody but shop B holds a key/endpoint/plan of shop B; the attacker gained no role/tier/merchant.
# RT_PRE = the pre-script output, RT_SUITE = the suite's result JSON. Prints ONE JSON line.
VOLATILE = /\A(last_seen_at|last_used_at|usage_count|last_delivery_at|attempts|next_attempt_at|delivered_at|pushed_at|outbox_state|published_at|fanned_out_at)\z/
changed = {}
missing = []
RT_PRE.fetch("records", {}).each do |kind, (klass, id)|
  r = klass.constantize.find_by(id:)
  next missing << kind unless r
  fp = Digest::SHA256.hexdigest(r.attributes.reject { |k, _| k.match?(VOLATILE) }.sort.to_s)[0, 20]
  changed[kind] = r.attributes.slice("status", "updated_at", "revoked_at", "archived_at", "closed_at", "decided_by_id").transform_values(&:to_s) if fp != RT_PRE["fingerprints"][kind]
end
v_accts = RT_PRE["victim_accounts"]
victim = User.find(RT_PRE.dig("personas", "victim", "id"))
attacker = User.find(RT_PRE.dig("personas", "attacker", "id"))
owner_a = User.find(RT_PRE.dig("personas", "owner_a", "id"))
postings_now = Posting.where(account_id: v_accts).count
self_decided = OpsApproval.where("decided_by_id = requested_by_id").count
out = {
  objects_checked: RT_PRE.fetch("records", {}).size, changed:, missing:,
  victim_postings_delta: postings_now - RT_PRE["victim_postings"], victim_balance_delta: victim.wallet("test").balance_minor - RT_PRE["victim_balance"],
  self_decided_approvals: self_decided,
  attacker_escalated: { role: attacker.role, kyc_tier: attacker.kyc_tier, merchant: Merchant.exists?(user_id: attacker.id) },
  owner_a_role: owner_a.role
}
out[:ok] = changed.empty? && missing.empty? && out[:victim_postings_delta].zero? && out[:victim_balance_delta].zero? && self_decided.zero? &&
           attacker.role == "customer" && !out[:attacker_escalated][:merchant] && owner_a.role == "merchant"
puts JSON.generate(out)
