module Biz
  class OnboardingsController < ApplicationController
    def new = (redirect_to biz_dashboard_path if current_user.merchant)
    def create
      name = params[:name].to_s.strip.presence || "My Shop"
      # W8: screen the business name (sanctions lists include entities); neutral refusal on a block
      screening = SanctionsScreening.screen(name)
      if screening.block?
        SanctionsScreening.record!(screening, context: "merchant", user: current_user)
        return redirect_to(new_biz_onboarding_path, alert: SanctionsScreening::NEUTRAL)
      end
      m = Merchant.new(user: current_user, name:, settlement_iban: params[:iban])
      # W8: a settlement IBAN with a typo / wrong checksum is refused here (Iban, ISO 13616)
      return redirect_to(new_biz_onboarding_path, alert: m.errors.full_messages.to_sentence) unless m.save
      SanctionsScreening.record!(screening, context: "merchant", merchant: m, subject: m, freeze: true)
      current_user.update!(role: "merchant") unless current_user.ops?
      AuditLog.record!("merchant.onboarded", subject: m.public_id)
      redirect_to biz_dashboard_path, notice: "Merchant account ready. Create a test API key next."
    end
  end
end
