# Strict CSP: only our own scripts/styles; no inline scripts (nonce for importmap).
Rails.application.configure do
  config.content_security_policy do |policy|
    policy.default_src :self
    policy.font_src    :self, :data
    policy.img_src     :self, :data
    policy.object_src  :none
    policy.script_src  :self
    policy.style_src   :self
    policy.frame_ancestors :none        # no clickjacking: we cannot be iframed
    policy.base_uri    :self
    policy.form_action :self
    policy.connect_src :self
    policy.upgrade_insecure_requests true
    policy.report_uri  "/csp-reports"    # + "report-to csp" (config/initializers/security_reporting.rb)
  end
  config.content_security_policy_nonce_generator = ->(request) { SecureRandom.base64(16) }
  # style-src nonce: Turbo's progress bar injects a <style> tagged with the page nonce (no unsafe-inline)
  config.content_security_policy_nonce_directives = %w[script-src style-src]
  config.content_security_policy_nonce_auto = true
end
