# W6 demo coherence (idempotent):  bin/rails runner db/seeds/w6_demo.rb
#
# W1's SSRF guard (SafeHttp) refuses live webhook endpoints that are not public https, so
# the old live endpoint that pointed at the sandbox bank (http://banksim:4000) was disabled
# with "ssrf_guard: live endpoints must use https" and showed up as a broken endpoint.
# A live endpoint can never point at an internal host without weakening the guard, so the
# demo uses the Stripe model instead: the sandbox bank's receiver is the Sandbox-mode
# endpoint (allow-listed by exact host:port for test mode only), and live endpoints that
# the guard refused are archived (row + delivery history kept, hidden, never sent to).
n = 0
WebhookEndpoint.where(mode: "live", enabled: false, archived_at: nil).where("disabled_reason LIKE 'ssrf_guard:%'").find_each do |ep|
  ep.update_columns(archived_at: Time.current, disabled_reason: "archived: #{ep.disabled_reason}"[0, 250], updated_at: Time.current)
  AuditLog.record!("webhook_endpoint.archived", subject: ep.url, endpoint_id: ep.id, reason: "w6 demo: refused by ssrf guard")
  n += 1
end
# KYC identity of applications from before W6 moves into the per-user sealed blob (crypto-shredding).
resealed = KycApplication.where(pii_sealed: nil).find_each.count(&:reseal_legacy!)
puts "resealed #{resealed} legacy KYC application(s)"
# Users who signed up with an empty CNIC/phone field before W6 stored "" (see User normalizes).
blank = User.where.not(cnic: nil).or(User.where(phone: "")).find_each.count { |u| (u.cnic == "" || u.phone == "") && u.update_columns(cnic: u.cnic.presence, phone: u.phone.presence) }
puts "cleared #{blank} empty CNIC/phone value(s)"
puts "archived #{n} refused live endpoint(s); sandbox endpoints: #{WebhookEndpoint.where(mode: 'test', archived_at: nil, enabled: true).count}"
