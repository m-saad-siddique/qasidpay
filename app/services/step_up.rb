# Step-up authentication for risky actions (big transfers, withdrawals).
#
# Two ways to approve, both bound to THIS action:
#   * a passkey assertion  -> StepUpsController grants a one-time, 2-minute grant whose
#     digest = sha256(purpose | amount | payee). Changing amount or payee after approval
#     voids it (WYSIWYS: what you see is what you sign - PSD2 RTS art. 5 "dynamic linking").
#   * a fresh TOTP code (fallback), single-use via last_totp_step.
module StepUp
  module_function

  def digest(purpose:, amount_minor:, target:)
    OpenSSL::Digest::SHA256.hexdigest([purpose.to_s, Integer(amount_minor), target.to_s.strip.downcase].join("|"))
  end

  # true when the action is approved; consumes the grant / the TOTP step.
  def approve!(session:, user:, purpose:, amount_minor:, target:, totp_code: nil)
    return true if totp_code.present? && user.totp_enabled && user.verify_totp!(totp_code)
    session.present? && session.consume_step_up!(digest(purpose:, amount_minor:, target:))
  end
end
