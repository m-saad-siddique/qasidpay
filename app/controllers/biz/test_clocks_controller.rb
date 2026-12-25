module Biz
  # Sandbox time travel: subscribe a test customer on a clock, then move the clock
  # forward to see renewals, failed charges and dunning happen in seconds.
  class TestClocksController < BaseController
    before_action { redirect_to(biz_dashboard_path, alert: "Test clocks are sandbox-only - switch to Sandbox.") unless current_mode == "test" }

    def index
      @clocks = merchant.test_clocks.order(id: :desc)
      @plans = merchant.plans.where(mode: "test", active: true)
    end

    def create
      clock = merchant.test_clocks.create!(name: params[:name].to_s[0, 60].presence || "Clock #{Time.current.strftime('%H:%M')}", frozen_time: Time.current)
      # Only the merchant's OWN sandbox wallet can be the test customer: a mandate is
      # consent, and nobody may consent on another person's behalf.
      if (plan = policy_scope(Plan).find_by(public_id: params[:plan], mode: "test"))
        user = current_user
        mandate = SubscriptionsService.consent!(user:, merchant:, mode: "test", max_amount_minor: plan.amount_minor, ip: request.remote_ip)
        SubscriptionsService.subscribe!(plan:, user:, mandate:, test_clock: clock)
      end
      redirect_to biz_test_clocks_path, notice: "Clock created."
    rescue SubscriptionsService::Error => e
      redirect_to biz_test_clocks_path, alert: e.message
    end

    def advance
      clock = policy_scope(TestClock).find_by!(public_id: params[:id])
      n = SubscriptionsService.advance_clock!(clock, to: clock.frozen_time + params[:days].to_i.clamp(1, 400).days)
      redirect_to biz_test_clocks_path, notice: "Moved to #{clock.reload.frozen_time.to_date} · #{n} billing action(s)."
    rescue SubscriptionsService::Error => e
      redirect_to biz_test_clocks_path, alert: e.message
    end
  end
end
