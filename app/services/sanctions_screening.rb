# W8 layers: sanctions + PEP screening (docs/upgrade/W8-parts/layers-sanctions.md).
#
#   r = SanctionsScreening.screen(name, dob:, nationality:)       # pure: best hit, no writes
#   SanctionsScreening.record!(r, context:, user:, merchant:, subject:, freeze:)
#
# Decision bands (tuned on the labelled set in test/services/w8/layers_sanctions_test.rb):
#   score >= BLOCK   block   - a sanctions-list hit: refuse onboarding / the payee; an EXISTING
#                              customer is frozen at once (UNSC 1267/1373, FATF R.6 "without delay")
#   score >= REVIEW  review  - possible match, or ANY PEP hit (FATF R.12: enhanced due diligence,
#                              not refusal), or a weak AKA: a RiskCase is opened for ops and the
#                              party's money-out is frozen until ops releases it
#   below            clear
# Where it runs: sign-up (RegistrationsController), KYC submission (KycService.submit!), new
# payee (RaastService.add_beneficiary!), merchant onboarding (Biz::OnboardingsController,
# ConnectService.create_account!) and the daily rescreen of everyone when the list version
# changes (FinancialOpsJob "sanctions_rescreen").
# Every decision is an append-only ScreeningResult + an AuditLog row + a structured event
# (ids, list, uid, score - never the screened name). Customers get a neutral message only
# (no tipping-off: AMLA 2010 s.34 / FATF R.21).
module SanctionsScreening
  BLOCK = 0.90
  REVIEW = 0.80
  WEAK_ALIAS_MIN = 0.97       # weak AKAs (OFAC "low quality") only count on a near-exact match
  NEUTRAL = "We could not complete this request. Please contact support."

  Result = Data.define(:decision, :score, :entry, :matched, :list_version, :name) do
    def clear? = decision == "clear"
    def block? = decision == "block"
    def review? = decision == "review"
  end

  module_function

  def screen(name, dob: nil, nationality: nil, review: REVIEW)   # review: only for threshold sweeps in tests
    q = Sanctions::Matcher.prepare(name)
    best = nil
    Sanctions::List.names.each do |n|
      s = Sanctions::Matcher.score(q, n.prepared)
      next if s < 0.5
      s += Sanctions::Matcher.dob_adjust(dob, n.entry.dob) + Sanctions::Matcher.nationality_adjust(nationality, n.entry.nationality)
      s = s.clamp(0.0, 1.0)
      next if n.quality == "weak" && s < WEAK_ALIAS_MIN
      best = [s, n] if best.nil? || s > best[0]
    end
    version = Sanctions::List.version
    return Result.new(decision: "clear", score: best ? best[0].round(3) : 0.0, entry: nil, matched: nil, list_version: version, name:) if best.nil? || best[0] < review
    s, n = best
    decision = s >= BLOCK && !n.entry.pep && n.quality != "weak" ? "block" : "review"
    Result.new(decision:, score: s.round(3), entry: n.entry, matched: n.text, list_version: version, name:)
  end

  # Persist the decision; on a hit raise a RiskAlert, open/attach the subject's RiskCase and
  # (freeze: true) freeze the party's money-out until ops releases the case.
  def record!(r, context:, user: nil, merchant: nil, subject: nil, freeze: false)
    user = User.find(user.id) if user          # fresh rows: callers may hold objects with unsaved changes
    merchant = Merchant.find(merchant.id) if merchant
    ScreeningResult.transaction(requires_new: true) do
      alert = nil
      unless r.clear?
        alert = RiskAlert.create!(user:, merchant:, rule: r.entry.pep ? "pep_match" : "sanctions_#{r.decision}",
                                  severity: r.block? ? "critical" : "high", decision: r.decision,
                                  details: { context:, list: r.entry.list, entry_uid: r.entry.uid, score: r.score,
                                             list_version: r.list_version, pep: r.entry.pep })
        kase = RiskCasesService.attach!(alert) if user || merchant
        freeze_for_review!(kase, user:, merchant:, alert:) if freeze && kase
      end
      sr = ScreeningResult.create!(context:, decision: r.decision, score_milli: (r.score * 1000).round, list_version: r.list_version,
                                   list_name: r.entry&.list, entry_uid: r.entry&.uid, pep: r.entry&.pep || false,
                                   query_name: r.name.to_s[0, 200], query_digest: digest(r.name), user:, merchant:,
                                   subject_type: subject&.class&.name, subject_id: subject&.id, risk_alert: alert, created_at: Time.current)
      AuditLog.record!("sanctions.#{r.decision}", subject: sr.public_id, user:, context:, list_version: r.list_version,
                       entry_uid: r.entry&.uid, score: r.score, merchant_id: merchant&.id)
      StructuredEvents.emit("audit.sanctions_screened", screening_id: sr.id, context:, decision: r.decision,
                            score_milli: sr.score_milli, list: r.entry&.list, entry_uid: r.entry&.uid, user_id: user&.id, merchant_id: merchant&.id)
      sr
    end
  end

  def screen_and_record!(name, context:, dob: nil, nationality: nil, **opts)
    r = screen(name, dob:, nationality:)
    [r, record!(r, context:, **opts)]
  end

  # System freeze for a compliance hit (same effect as an ops freeze: money OUT is refused,
  # money IN still lands). Only an ops user can release it (RiskCasesService.release!).
  def freeze_for_review!(kase, user:, merchant:, alert:)
    kase.lock!
    user&.update!(frozen_at: Time.current, frozen_reason: "compliance review")
    merchant&.update!(frozen_at: Time.current)
    if %w[open].include?(kase.status)
      kase.status = "frozen"
      kase.severity = alert.severity
    end
    kase.notes = kase.notes + [{ "at" => Time.current.iso8601, "by" => "sanctions-screening",
                                 "text" => "#{alert.rule} (#{alert.details['list']} #{alert.details['entry_uid']}, score #{alert.details['score']}) - money-out frozen pending review" }]
    kase.save!
  end

  def digest(name)
    key = Rails.application.key_generator.generate_key("qasidpay sanctions query digest v1", 32)
    OpenSSL::HMAC.hexdigest("SHA256", key, Sanctions::Matcher.prepare(name).tokens.sort.join(" "))
  end

  # Re-screen every customer and merchant when the list version changed (FATF R.6: new
  # designations apply to existing customers "without delay"). Only hits are recorded, plus
  # one "rescreen_run" marker per version so the run is not repeated.
  def rescreen!(force: false)
    version = Sanctions::List.version
    return 0 if !force && ScreeningResult.where(context: "rescreen_run", list_version: version).exists?
    hits = 0
    User.where(frozen_at: nil).select(:id, :full_name).find_each(batch_size: 1000) do |u|
      r = screen(u.full_name)
      next if r.clear? || ScreeningResult.where(context: "rescreen", user_id: u.id, list_version: version, entry_uid: r.entry.uid).exists?
      record!(r, context: "rescreen", user: User.find(u.id), subject: u, freeze: true)
      hits += 1
    end
    Merchant.where(frozen_at: nil).find_each(batch_size: 500) do |m|
      r = screen(m.name)
      next if r.clear? || ScreeningResult.where(context: "rescreen", merchant_id: m.id, list_version: version, entry_uid: r.entry.uid).exists?
      record!(r, context: "rescreen", merchant: m, subject: m, freeze: true)
      hits += 1
    end
    ScreeningResult.create!(context: "rescreen_run", decision: "clear", list_version: version, score_milli: hits, created_at: Time.current)
    hits
  end
end
