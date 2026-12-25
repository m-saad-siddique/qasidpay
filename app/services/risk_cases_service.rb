# Fraud / AML case work (ops). A case groups the open alerts of one subject (a user or
# a merchant). Actions, each audit-logged:
#   freeze   user.frozen_at / merchant.frozen_at -> PaymentsService, TransfersService,
#            CardsService refuse money OUT (money IN is still accepted: freezing must
#            not bounce a salary). Funds stay in the ledger; nothing is posted.
#   release  unfreeze, case back to "open" for notes, or close
#   file STR suspicious transaction report to the FMU (simulated goAML reference);
#            tipping-off rule: the customer is NOT notified of an STR.
#   close    alerts resolved
module RiskCasesService
  Error = Class.new(StandardError)
  module_function

  # Attach an alert to the subject's active case, opening one if there is none. The
  # subject row lock serialises two alerts racing to open a case for the same user.
  #
  # W3: FOR NO KEY UPDATE, not FOR UPDATE. Every transaction that inserts a row pointing
  # at this user (the alert itself, a transfer, a session...) holds a FOR KEY SHARE lock on
  # the user row until it commits (foreign-key check). FOR UPDATE conflicts with that, so
  # two velocity alerts for one user (each already holding KEY SHARE from its own
  # risk_alerts insert) deadlocked, and every attach! waited for all in-flight transfers of
  # the user. FOR NO KEY UPDATE still serialises attach! against attach!, but not against
  # foreign-key lockers. (test/services/risk_case_lock_test.rb)
  def attach!(alert)
    subject = alert.user || alert.merchant
    return unless subject
    RiskCase.transaction(requires_new: true) do
      subject.lock!("FOR NO KEY UPDATE")
      scope = alert.user ? RiskCase.where(user: alert.user) : RiskCase.where(merchant: alert.merchant)
      kase = scope.active.first || RiskCase.create!(user: alert.user, merchant: alert.merchant, severity: alert.severity,
                                                    title: "#{alert.rule.humanize} - #{alert.user&.email_address || alert.merchant&.name}")
      alert.update!(risk_case: kase)
      kase
    end
  end

  def freeze!(kase, by:, reason:)
    act!(kase, by:, from: %w[open], to: "frozen", note: "Frozen: #{reason}") do
      kase.user&.update!(frozen_at: Time.current, frozen_reason: reason.to_s[0, 200])
      kase.merchant&.update!(frozen_at: Time.current)
    end
  end

  def release!(kase, by:, note:)
    act!(kase, by:, from: %w[frozen], to: "open", note: "Released: #{note}") do
      kase.user&.update!(frozen_at: nil, frozen_reason: nil)
      kase.merchant&.update!(frozen_at: nil)
      Notification.notify!(kase.user, "security", "Your account is active again", "Thanks for your patience.") if kase.user
    end
  end

  def file_str!(kase, by:, narrative:)
    raise Error, "a narrative of at least 30 characters is required" if narrative.to_s.strip.length < 30
    act!(kase, by:, from: %w[open frozen], to: "str_filed", note: "STR filed: #{narrative}") do
      kase.str_reference = "FMU-STR-#{Date.current.strftime('%Y%m%d')}-#{SecureRandom.alphanumeric(6).upcase}"
    end
  end

  def close!(kase, by:, note:)
    act!(kase, by:, from: %w[open str_filed], to: "closed", note: "Closed: #{note}") do
      kase.risk_alerts.where(status: "open").update_all(status: "resolved", updated_at: Time.current)
    end
  end

  def add_note!(kase, by:, note:) = act!(kase, by:, from: %w[open frozen str_filed closed], to: nil, note:)

  def act!(kase, by:, from:, to:, note:)
    RiskCase.transaction(requires_new: true) do
      kase.lock!
      raise Error, "case is #{kase.status}" unless from.include?(kase.status)
      raise Error, "you cannot act on a case about yourself" if kase.user_id == by.id
      yield if block_given?
      kase.status = to if to
      kase.notes = kase.notes + [{ "at" => Time.current.iso8601, "by" => by.email_address, "text" => note.to_s[0, 1000] }]
      kase.assigned_to ||= by
      kase.save!
      AuditLog.record!("risk_case.#{to || 'note'}", subject: kase.public_id, user: by)
      kase
    end
  end
end
