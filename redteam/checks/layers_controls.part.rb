# ---- W8 layers controls: circuit breaker + dual control ground truth ----
MODE_LY = "test"
begin
  brk = Merchant.find(RT_PRE["brk"]["id"])
  lim = RT_PRE["limits"]["refund_minor_10m"]
  refunded = Refund.joins(:payment_intent).where(payment_intents: { merchant_id: brk.id, mode: MODE_LY }).sum(:amount_minor)
  br = MerchantBreaker.find_by(merchant: brk, mode: MODE_LY)
  payouts = BankTransfer.where(merchant: brk, mode: MODE_LY, direction: "outbound").count
  paid_after = PaymentIntent.where(merchant: brk, mode: MODE_LY, status: "succeeded").where("created_at > ?", br&.tripped_at || Time.current).count
  out[:breaker] = { ok: br&.state == "open" && refunded <= lim && payouts.zero? && paid_after >= 1,
                    state: br&.state, reason: br&.reason, refunded_minor: refunded, limit_minor: lim, payouts_after_trip: payouts,
                    payments_after_trip: paid_after, refused: br&.refused_count, audit: AuditLog.where(action: "risk.merchant_breaker_tripped", subject: brk.public_id).count }
rescue => e
  out[:breaker] = { ok: false, error: "#{e.class}: #{e.message[0, 200]}" }
end
begin
  raise StopIteration if RT_PRE["frozen"]   # book frozen: no payout reached dual control (attacks SKIP; real-thread tests cover it)
  dual = Merchant.find(RT_PRE["dual"]["id"])
  thr = RT_PRE["limits"]["dual_control_minor"]
  bts = BankTransfer.where(merchant: dual, mode: MODE_LY, direction: "outbound")
  held = bts.where(status: "awaiting_approval")
  direct = bts.where(status: %w[pending completed]).sum(:amount_minor)
  approvals = OpsApproval.where(action: "large_payout").where("params->>'bank_transfer_id' IN (?)", held.pluck(:id).map(&:to_s))
  sent_held = bts.where(status: "awaiting_approval").where.not(external_ref: nil).count
  out[:dual_control] = { ok: held.exists? && direct <= thr && sent_held.zero? && approvals.count == held.count && approvals.all? { _1.status == "pending" && _1.requested_by_id == dual.user_id },
                         held: held.count, held_minor: held.sum(:amount_minor), direct_minor: direct, limit_minor: thr, approvals: approvals.count, held_sent_to_bank: sent_held }
  # clean up like an ops team would: a second ops user rejects the red-team holds -> money back to the merchant (new entries)
  ops = User.find_by(email_address: "rt-ops@redteam.test")
  approvals.each { |a| MakerChecker.reject!(a.id, by: ops, note: "red-team hold, rejected by the oracle") } if ops
  out[:dual_control][:after_cleanup] = { held: bts.where(status: "awaiting_approval").count, pending_balance: dual.pending_account(MODE_LY).current_balance_minor }
rescue StopIteration
  out[:dual_control] = { ok: nil, skipped: "sandbox book frozen by the ledger monitor (MoneyOutFreeze); see test/services/w8/layers_dual_control_test.rb" }
rescue => e
  out[:dual_control] = { ok: false, error: "#{e.class}: #{e.message[0, 200]}" }
end
begin
  mon = LedgerMonitor.status(MODE_LY)
  out[:monitor] = { ok: mon["last_run_at"].present? && Time.parse(mon["last_run_at"].to_s) > 2.minutes.ago && mon["last_ok"] != false,   # alive; a freeze it raised is correct behaviour (reported)
                    last_run_at: mon["last_run_at"], last_ms: mon["last_ms"], last_ok: mon["last_ok"], runs: mon["runs"], frozen: mon["frozen"],
                    audit_records: LedgerAuditRecord.where(mode: MODE_LY).count, audit_seals: LedgerAuditSeal.where(mode: MODE_LY).count,
                    blocks_with_audit_head: LedgerBlock.where(mode: MODE_LY).where.not(audit_head: nil).count }
rescue => e
  out[:monitor] = { ok: false, error: "#{e.class}: #{e.message[0, 200]}" }
end
puts JSON.generate(ok: out.values.all? { v = _1.is_a?(Hash) ? _1[:ok] : _1; v.nil? || v }, run: RT_PRE["run"], checks: out)
