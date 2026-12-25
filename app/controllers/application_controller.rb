class ApplicationController < ActionController::Base
  include Authentication
  include Pundit::Authorization   # W6: app/policies (deny by default)
  rescue_from Pundit::NotAuthorizedError, with: :not_authorized
  allow_browser versions: :modern
  before_action :set_request_context
  helper_method :current_mode

  private
    def set_request_context
      Current.ip_address = request.remote_ip
      Current.request_id = request.request_id
      Rails.event.set_context(request_id: request.request_id)   # W6: joins structured events to the request (cleared per request by the executor)
    end

    # W6: console-level refusals keep the old behaviour (back to the wallet with a message);
    # a record the user may not touch is answered as if it did not exist (no ID probing).
    def not_authorized(e)
      if e.policy.is_a?(BizPolicy) || e.policy.is_a?(OpsPolicy)
        redirect_to wallet_path, alert: e.policy.is_a?(OpsPolicy) ? "Ops only." : "Merchant account required."
      else
        head :not_found
      end
    end

    # The UI can switch between the live book and the sandbox (test) book.
    def current_mode = session[:mode].presence_in(Account::MODES) || "live"

    # W4: money-out from a web form. Above the step-up threshold the user approves the
    # exact amount + payee with a passkey/TOTP (StepUp); every form carries its own
    # idempotency key, so a double click or a resubmit runs the action once.
    def step_up_ok?(amount_minor, purpose, target)
      return true if amount_minor <= User::STEP_UP_THRESHOLD
      current_user.strong_auth_enrolled? &&
        StepUp.approve!(session: Current.session, user: current_user, purpose:, amount_minor:, target:, totp_code: params[:totp_code])
    end

    # W8 x W12: every web money-out form is scored by BehaviourRisk (block >= 75, step-up >= 40), the
    # same score as web transfers, the API and the app. Returns the score context, or nil when the
    # amount is above the step-up threshold and the passkey / TOTP approval failed (the caller then
    # redirects with its usual alert). Below the threshold the user steps up only when the score asked
    # for it: the form comes back with step_up=1 (or the user typed a 2FA code), and the approval is
    # bound to THIS amount + payee like any step-up. The form posts its behaviour hint as `bh`.
    def money_out_context(amount_minor, purpose, target)
      stepped_up =
        if amount_minor > User::STEP_UP_THRESHOLD
          return nil unless step_up_ok?(amount_minor, purpose, target)
          true
        elsif (params[:step_up] == "1" || params[:totp_code].present?) && current_user.strong_auth_enrolled?
          StepUp.approve!(session: Current.session, user: current_user, purpose:, amount_minor:, target:, totp_code: params[:totp_code])
        else
          false
        end
      BehaviourRisk.context(channel: "web", session: Current.session, hint: params[:bh], step_up_passed: stepped_up, mode: current_mode)
    end

    # The flash for a refusal: a behaviour step-up asks for the passkey / 2FA code (or for one to be set
    # up first); a block is the standard "Blocked by risk check" message (the RiskAlert + case are written).
    def money_out_alert(code, message)
      return message unless code.to_s == "step_up_required"
      current_user.strong_auth_enrolled? ? message : "This payment needs a second factor. Turn on 2FA or add a passkey under Security, then try again."
    end

    def run_once(&)
      key = params[:idempotency_key].presence || SecureRandom.uuid
      Idempotency.run(scope: "user:#{current_user.id}", key: key.to_s[0, 100], fingerprint: Idempotency.fingerprint(request), &)
    end

    # Rupees as typed in a form -> Integer paisa, or nil. W8: plain ASCII digits only, an
    # optional "." with 1-2 decimals, thousands commas allowed. No exponents ("1e3"), hex,
    # signs, locale decimal commas ("1.000,50") or non-ASCII digits - BigDecimal accepted
    # "1e3" as Rs 1,000. Integer maths only.
    RUPEES = /\A(\d{1,12})(?:\.(\d{1,2}))?\z/
    def parse_rupees(value)
      m = value.to_s.strip.delete(",").match(RUPEES) or return nil
      paisa = m[1].to_i * 100 + m[2].to_s.ljust(2, "0").to_i
      paisa.positive? ? paisa : nil
    end
end
