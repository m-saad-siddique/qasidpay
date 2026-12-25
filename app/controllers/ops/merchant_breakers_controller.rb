module Ops
  # W8 layers: reset a tripped merchant circuit breaker (MerchantBreaker). Strong session, audited.
  class MerchantBreakersController < BaseController
    before_action :require_strong_session!

    def reset
      br = MerchantBreaker.find(params[:id])
      authorize br, :reset?
      br.reset!(by: current_user, note: params[:note])
      redirect_to ops_approvals_path, notice: "Circuit breaker for #{br.merchant.name} (#{br.mode}) reset."
    end
  end
end
