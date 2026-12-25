# Operational alerts for the ops console (re-uses risk_alerts, user = nil).
# Deduplicated: one open alert per (rule, key).
module OpsAlerts
  module_function

  def raise!(rule, key:, message:, severity: "high")
    return if RiskAlert.where(rule:, status: "open").where("details->>'key' = ?", key.to_s).exists?
    Rails.logger.error("[ops-alert] #{rule} #{key}: #{message}")
    RiskAlert.create!(user: nil, rule:, severity:, decision: "review", details: { key: key.to_s, message: })
  end
end
