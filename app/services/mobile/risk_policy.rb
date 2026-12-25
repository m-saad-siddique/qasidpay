# W12: device risk from integrity signals + the server's attestation verdict (PROTOCOL §6).
# The client is never trusted alone: its signals can only RAISE risk (a tampered app simply reports
# "all clean", so a clean report never lowers what attestation said).
#   high   -> money-out refused (403 risk_blocked), read-only still works; RiskAlert + case
#   medium -> biometric presence on EVERY money-out
#   low    -> presence above the step-up threshold only
module Mobile
  module RiskPolicy
    BOOLS = %w[rooted emulator debugger debuggable hooked frida adb_enabled dev_options].freeze
    STRINGS = %w[installer signature_sha256 os_version security_patch model].freeze
    ORDER = %w[low medium high].freeze

    module_function

    # Accepts snake_case or the app's camelCase; keeps only known fields, bounded.
    def normalize(raw)
      h = raw.respond_to?(:to_unsafe_h) ? raw.to_unsafe_h : raw.to_h
      h = h.transform_keys { _1.to_s.underscore }
      out = BOOLS.to_h { [_1, ActiveModel::Type::Boolean.new.cast(h[_1]) || false] }
      STRINGS.each { |k| out[k] = h[k].to_s[0, 100] if h[k].present? }
      out["details"] = Array(h["details"]).first(20).map { _1.to_s[0, 120] }
      out
    end

    def level(signals, verdict)
      s = signals || {}
      return "high" if s["hooked"] || s["frida"] || verdict == "failed"
      return "medium" if s["rooted"] || s["debugger"] || %w[basic unverified].include?(verdict)
      return "medium" if !Attestation.sandbox? && (s["emulator"] || s["debuggable"])
      "low"
    end

    def max(a, b) = ORDER[[ORDER.index(a.to_s) || 0, ORDER.index(b.to_s) || 0].max]

    # New signals: the level can go up (never down by the client's word alone, except back to what
    # the stored attestation verdict allows when a fresh server-verified attestation says so).
    def update!(device, signals, verdict: device.attestation_verdict, attested: false)
      new_level = level(signals, verdict)
      new_level = max(new_level, device.risk_level) unless attested
      raised = ORDER.index(new_level) > ORDER.index(device.risk_level)
      device.update!(signals:, risk_level: new_level, attestation_verdict: verdict)
      alert!(device, signals, verdict) if raised
      new_level
    end

    def alert!(device, signals, verdict)
      lvl = level(signals, verdict)
      return if lvl == "low"
      flags = (BOOLS.select { signals[_1] } + ["attestation:#{verdict}"]).join(", ")
      RiskEngine.flag(device.user, "mobile_integrity", lvl == "high" ? "high" : "medium", lvl == "high" ? :block : :review,
                      "app integrity #{lvl} on #{device.label}: #{flags}", device_id: device.public_id)
    end
  end
end
