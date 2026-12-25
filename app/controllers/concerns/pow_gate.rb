# W8 bots: proof-of-work for HTML forms (see ProofOfWork). A controller asks for the
# difficulty it needs right now (BotGuard decides, adaptive), renders shared/_pow with
# @pow, and checks the answer before doing any expensive work.
module PowGate
  extend ActiveSupport::Concern

  included { helper_method :pow_fields }

  private

  def prepare_pow(scope, bits)
    @pow = bits.to_i.positive? ? { challenge: ProofOfWork.issue(scope:, bits:), bits: bits.to_i } : nil
  end

  def pow_fields = @pow

  # true when no PoW is needed or the posted answer is valid for `scope` at >= `bits`.
  def pow_passed?(scope, bits)
    return true unless bits.to_i.positive?
    res = ProofOfWork.verify(params[:pow_challenge], params[:pow_nonce], scope:, min_bits: bits.to_i)
    # a structured event, not an AuditLog row: the audit chain is serialised, and a flood of
    # refused attempts must not become a write amplifier against it
    unless res.ok
      StructuredEvents.emit("audit.bots_pow_refused", scope:, reason: res.reason, bits: bits.to_i)
      BotGuard.pow_refused!(scope:, ip: request.remote_ip)
    end
    res.ok
  end

  # W8 bots: a session whose sign-in looked like credential stuffing (Session#bot_risk >= 40) may
  # not plant new credentials or payees unless it has passed a second factor (the real owner
  # signs in again from a known device, or with 2FA). Industry: "cooling-off" for new payees /
  # devices after a suspicious login (UK Finance, PSD2 TRA).
  def refuse_risky_session!(what)
    s = Current.session
    return if s.nil? || s.second_factor_passed || s.bot_risk.to_i < 40 || !BotGuard.enforce?
    AuditLog.record!("security.risky_session_refused", subject: "session:#{s.id}", action: what, score: s.bot_risk)
    msg = "This sign-in looked unusual, so you can't #{what} from it. Sign in again with 2FA or from a device you've used before."
    request.format.json? || request.xhr? ? render(json: { error: msg }, status: :forbidden) : redirect_to(security_path, alert: msg)
  end
end
