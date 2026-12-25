# KYC tier upgrade: customer form -> simulated NADRA Verisys (banksim /v1/nadra/verisys:
# CNIC + name + date of birth match score) -> ops queue -> maker-checker approval.
module KycService
  Error = Class.new(StandardError)
  MATCH_THRESHOLD = 80
  module_function

  # W12: `biometric:` = the NADRA BVS result from Mobile::BiometricKyc (hashes + verdicts, never images).
  def submit!(user:, params:, biometric: nil)
    raise Error, "you already have the highest tier" if user.kyc_tier >= 2
    raise Error, "you already have an application in review" if user.kyc_applications.where(status: %w[submitted pending_review pending_approval]).exists?
    app = user.kyc_applications.new(params.slice(:full_name, :father_name, :cnic, :date_of_birth, :address, :cnic_issue_date, :occupation, :source_of_funds)
                                          .merge(target_tier: user.kyc_tier + 1))
    raise Error, app.errors.full_messages.to_sentence unless app.valid?
    app.save!
    # W8: sanctions / PEP screening of the declared identity (name + DOB; CNIC holder = PK).
    # Block: application rejected (neutral reason) and the account frozen (asset freeze);
    # review: a RiskCase for enhanced due diligence, money-out frozen until ops releases it.
    screening = SanctionsScreening.screen(app.full_name, dob: app.date_of_birth, nationality: "PK")
    SanctionsScreening.record!(screening, context: "kyc", user:, subject: app, freeze: true)
    if screening.block?
      app.update!(status: "rejected", rejection_reason: "identity could not be verified - please contact support")
      AuditLog.record!("kyc.submitted", subject: app.public_id, user:, screening: screening.decision)
      return app
    end
    verify!(app)
    apply_biometric!(app, biometric) if biometric
    AuditLog.record!("kyc.submitted", subject: app.public_id, user:, nadra: app.nadra_status, score: app.nadra_score)
    Notification.notify!(user, "kyc", "KYC application received", app.status == "rejected" ? "NADRA check failed: #{app.rejection_reason}" : "We'll review it shortly.")
    app
  end

  # W12: SBP requires biometric verification for wallets. A failed BVS rejects the application; an
  # unreachable BVS leaves it for manual ops review (like Verisys). Maker-checker is unchanged.
  def apply_biometric!(app, b)
    app.update!(bvs_status: b[:verdict], bvs_score: b[:match_score], bvs_ref: b[:ref], liveness_score: b[:liveness_score],
                selfie_sha256: b[:selfie_sha256], document_sha256: b[:document_sha256], bvs_checked_at: Time.current)
    return if %w[verified unavailable].include?(b[:verdict]) || app.status == "rejected"
    app.update!(status: "rejected", rejection_reason: "NADRA biometric check failed: #{b[:verdict].to_s.humanize(capitalize: false)}")
  end

  def verify!(app)
    res = BankClient.post("/v1/nadra/verisys", { cnic: app.cnic, name: app.full_name, dob: app.date_of_birth.to_s }, idempotency_key: "nadra-#{app.public_id}")
    score = res["score"].to_i
    ok = res["found"] && score >= MATCH_THRESHOLD
    app.update!(nadra_status: ok ? "verified" : "failed", nadra_score: score, nadra_ref: res["ref"],
                status: ok ? "pending_review" : "rejected", rejection_reason: (ok ? nil : (res["found"] ? "name/date of birth do not match NADRA record (score #{score})" : "CNIC not found at NADRA")))
  rescue BankClient::Error
    app.update!(nadra_status: "unavailable", status: "pending_review")   # ops can still review manually
  end

  # Ops maker: ask a second ops user to approve the tier change.
  def request_approval!(app:, by:, reason:)
    raise Error, "application is #{app.status}" unless app.status == "pending_review"
    a = MakerChecker.request!(action: "kyc_tier_change", by:, reason:,
                              params: { email: app.user.email_address, to_tier: app.target_tier, kyc_application_id: app.id })
    app.update!(status: "pending_approval", ops_approval: a)
    a
  end

  def reject!(app:, by:, reason:)
    raise Error, "application is #{app.status}" unless %w[pending_review pending_approval].include?(app.status)
    app.update!(status: "rejected", rejection_reason: reason.to_s[0, 200], decided_at: Time.current)
    AuditLog.record!("kyc.rejected", subject: app.public_id, user: by, reason: app.rejection_reason)
    Notification.notify!(app.user, "kyc", "KYC upgrade not approved", app.rejection_reason)
  end

  # Called by MakerChecker after the checker approved and the tier changed.
  def approved!(app_id)
    app = KycApplication.find_by(id: app_id) or return
    app.update!(status: "approved", decided_at: Time.current)
    Notification.notify!(app.user, "kyc", "You're now KYC tier #{app.target_tier}", "Higher limits are active.")
  end
end
