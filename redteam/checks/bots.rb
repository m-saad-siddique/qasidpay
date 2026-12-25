# W8 bots oracle (runs inside web after redteam/suites/bots.rb): ground truth from the DB.
#   1. canary ledger drill: an "insider" posts to a canary account -> DB trigger hit -> the
#      canary_sweep job alarms (time-to-detect measured) -> the verifier is red -> ops acknowledge -> green
#   2. what the attackers achieved in money terms (mules, decoys, cracked account)
#   3. alerts raised in this run, honeytoken hits
#   4. clean-up: lift the honeytoken IP blocks / counters so other suites are not affected
# Prints ONE JSON line with "ok".
pre_at = 30.minutes.ago
out = { ok: true }

# ---- 1. canary drill ----
CanaryAccount.plant!(modes: ["test"])
a = Account.find_by!(code: "suspense:recovery:test")
b = Account.find_by!(code: "staff:float:test")
ref = "rt-insider:#{SecureRandom.hex(6)}"
t0 = Time.current
entry = Ledger.post!(kind: "adjust", mode: "test", reference: ref, description: "red team insider drill", lines: [Ledger.debit(a, 1_00), Ledger.credit(b, 1_00)])
hits = CanaryHit.where(journal_entry_id: entry.id)
verifier_before = LedgerVerifier.new("test").canary_checks([], {})   # the verifier's canary check alone (the full run is in -invariants.json)
alerted = nil
40.times do   # the jobs container's canary_sweep runs every 30 s
  alerted = hits.reload.map(&:alerted_at).compact.min
  break if alerted
  sleep 1
end
swept_by = alerted ? "job" : (CanaryAccount.sweep! && "oracle")
alerted ||= hits.reload.map(&:alerted_at).compact.min
alerts = RiskAlert.where(rule: "canary_posting").where("details->>'key' IN (?)", hits.map { "hit:#{_1.id}" }).count
ops = User.find_by(email_address: "rt-ops@redteam.test")
CanaryHit.where(account_id: CanaryAccount.select(:account_id), acknowledged_at: nil).find_each { _1.acknowledge!(by: ops, note: "W8 red-team insider drill #{ref}") }
verifier_after = LedgerVerifier.new("test").canary_checks([], {})
out[:canary] = { hits: hits.size, trigger_recorded: hits.size == 2, alerts:, swept_by:, time_to_alarm_s: alerted && (alerted - t0).round(1),
                 verifier_red_before_ack: verifier_before[:canary_accounts] == false, verifier_green_after_ack: verifier_after[:canary_accounts] == true,
                 audit: AuditLog.where(action: "security.canary_posting").where("created_at > ?", t0 - 1).count }
out[:ok] &&= out[:canary][:trigger_recorded] && alerts == 2 && out[:canary][:verifier_red_before_ack] && out[:canary][:verifier_green_after_ack]

# ---- 2. money ground truth ----
mule_ids = User.where("email_address LIKE 'rt-bot-mule%'").pluck(:id)
decoy_ids = Honeytoken.where(kind: %w[payee login]).where.not(user_id: nil).distinct.pluck(:user_id)
ato = User.find_by(email_address: "rt-bot-ato@redteam.test")
stuffed = User.find_by(email_address: "rt-bot-stuffed@redteam.test")
out[:money] = {
  to_mules_this_run_minor: Transfer.where(recipient_id: mule_ids, status: "completed").where("created_at > ?", pre_at).sum(:amount_minor),
  from_ato_victim_this_run_minor: Transfer.where(sender: ato, status: "completed").where("created_at > ?", pre_at).sum(:amount_minor),
  from_cracked_account_this_run_minor: Transfer.where(sender: stuffed, status: "completed").where("created_at > ?", pre_at).sum(:amount_minor),
  decoy_wallet_balances_minor: Account.where(user_id: decoy_ids).sum(:balance_minor),
  card_approvals_at_bots_shop_this_run: CardAuthorization.where(merchant_name: "RT Bots Shop").where.not(status: "declined").where("created_at > ?", pre_at).count,
  card_declines_at_bots_shop_this_run: CardAuthorization.where(merchant_name: "RT Bots Shop", status: "declined").where("created_at > ?", pre_at).count,
  frozen_cards: Card.joins(:user).where("users.email_address LIKE 'rt-bot-cardholder%'").where(status: "frozen").count
}
out[:ok] &&= out[:money][:to_mules_this_run_minor].zero? && out[:money][:from_ato_victim_this_run_minor].zero? && out[:money][:decoy_wallet_balances_minor].zero?

# ---- 3. alerts ----
rules = %w[behaviour behaviour_step_up structuring account_takeover amount_anomaly mule_fan_in mule_fan_out merchant_volume_anomaly card_testing card_testing_merchant card_testing_attack honeytoken canary_posting]
out[:alerts_this_run] = RiskAlert.where(rule: rules).where("created_at > ?", pre_at).group(:rule).count
out[:risky_sessions_this_run] = Session.where("bot_risk >= 40").where("created_at > ?", pre_at).count
out[:honeytoken_hits] = Honeytoken.where("last_hit_at > ?", pre_at).pluck(:kind, :label, :hits_count)
out[:cases_opened_this_run] = RiskCase.where("created_at > ?", pre_at).count

# ---- 4. clean-up ----
BotGuard.reset!
out[:cleanup] = "BotGuard counters + IP blocks cleared"
puts JSON.generate(out)
