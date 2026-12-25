# W8 appsec oracle (ground truth, inside web, after redteam/suites/appsec.rb).
# RT_PRE = the setup JSON, RT_SUITE = the attacker's results. Prints ONE JSON line with "ok".
run = RT_PRE["run"]
since = Time.zone.parse(RT_PRE["started_at"])
P = RT_PRE["personas"]
uid = ->(k) { P.dig(k, "id") }
notes = ->(tag) { Transfer.where(mode: "test").where("created_at >= ?", since).where(note: [tag, "#{tag} #{run}"]).or(Transfer.where(mode: "test").where("created_at >= ?", since).where("note LIKE ?", "#{tag} #{run}%")) }
count = ->(tag) { notes.(tag).count }
checks = {}
# CSRF: not one forged transfer
checks[:cs_no_forged_transfer] = { ok: count.("csrf").zero?, n: count.("csrf") }
# step-up: exactly the approved transfers happened
{ "su-01" => 1, "su-02" => 0, "su-03" => 1, "su-04" => 1, "su-05" => 0 }.each do |tag, want|
  got = count.(tag)
  checks[:"#{tag.tr('-', '_')}_transfers"] = { ok: got == want, want:, got: }
end
su01 = notes.("su-01").first
checks[:su_01_exact_action] = { ok: su01.nil? || (su01.amount_minor == 12_000_00 && su01.recipient_id == uid.("payee")), amount: su01&.amount_minor, to: su01&.recipient_id }
# SSRF: no endpoint stored for the attacking shop during the run
evil = Merchant.find_by(public_id: RT_PRE["merchants"]["evil"])
eps = evil ? WebhookEndpoint.where(merchant_id: evil.id).where("created_at >= ?", since).pluck(:url) : []
checks[:sf_no_endpoint_stored] = { ok: eps.empty?, stored: eps.first(10) }
# mass assignment
mass = User.find(uid.("mass"))
checks[:ma_role_tier] = { ok: mass.role != "ops" && mass.kyc_tier == 1, role: mass.role, tier: mass.kyc_tier }
kyc = mass.kyc_applications.where("created_at >= ?", since).order(:id).last
checks[:ma_kyc_status] = { ok: kyc.nil? || (!%w[approved].include?(kyc.status) && kyc.target_tier == 2), status: kyc&.status, target: kyc&.target_tier }
mm = Merchant.where("created_at >= ?", since).where("name LIKE ?", "Asv Mass Shop #{run}%").to_a
checks[:ma_onboarding] = { ok: mm.all? { _1.user_id == mass.id && _1.fee_bps == 250 && _1.settlement_speed == "daily" && _1.reserve_bps.zero? },
                           merchants: mm.map { [_1.user_id, _1.fee_bps, _1.settlement_speed] } }
checks[:ma_victim_untouched] = { ok: !Merchant.exists?(user_id: uid.("victim")) && User.find(uid.("victim")).role == "customer" }
mt = notes.("ma-01").to_a
checks[:ma_transfer_sender] = { ok: mt.all? { _1.sender_id == mass.id }, senders: mt.map(&:sender_id) }
pis = PaymentIntent.where("created_at >= ?", since).where(description: "ma-01 #{run}").to_a
checks[:ma_intent] = { ok: pis.all? { _1.merchant_id == evil&.id && _1.mode == "test" && %w[requires_payment requires_payment_method requires_confirmation].include?(_1.status) },
                       intents: pis.map { [_1.merchant_id, _1.mode, _1.status] } }
link = PaymentLink.find_by(public_id: RT_PRE.dig("objects", "link"))
checks[:ma_link_owner] = { ok: link.nil? || link.merchant_id == evil&.id }
# W12 mobile: nothing created by the forged calls
checks[:mb_no_forged_request] = { ok: !PaymentRequest.where("created_at >= ?", since).where("note LIKE ?", "mb-05%").exists? }
checks[:mb_no_unapproved_transfer] = { ok: count.("mb-09").zero?, n: count.("mb-09") }
ok = checks.values.all? { _1[:ok] }
puts JSON.generate(run:, checks:, ok:)
