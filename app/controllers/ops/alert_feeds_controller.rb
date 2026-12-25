module Ops
  # W8 bots: machine-readable alert feed for a SIEM / SOC tool (and the red-team harness's
  # time-to-detect clock): risk alerts newest first, ids + rule + subject, no PII beyond the
  # subject's email (ops already sees it on the case pages). GET /ops/alerts.json?since_id=&rules[]=
  class AlertFeedsController < BaseController
    def show
      rel = RiskAlert.includes(:user, :merchant).order(id: :desc).limit(params.fetch(:limit, 200).to_i.clamp(1, 500))
      rel = rel.where("risk_alerts.id > ?", params[:since_id].to_i) if params[:since_id].present?
      rel = rel.where(rule: Array(params[:rules]).map(&:to_s).first(20)) if params[:rules].present?
      render json: { object: "list", data: rel.map { |a|
        { id: a.id, rule: a.rule, severity: a.severity, decision: a.decision, status: a.status, created_at: a.created_at.iso8601(3),
          user: a.user&.email_address, merchant: a.merchant&.public_id, case: a.risk_case_id, message: a.details["message"].to_s[0, 200],
          key: a.details["key"] }.compact } }
    end
  end
end
