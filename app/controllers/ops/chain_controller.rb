module Ops
  # Ops view of QasidChain: same explorer, live via Turbo Streams over Solid Cable,
  # amounts visible, plus a full anchor audit (Chain::AnchorCheck) per book.
  class ChainController < BaseController
    include ChainExplorer
    before_action { @ops = true }

    def show
      load_overview
      @audit = session.delete(:chain_audit)
    end

    def audit
      mode = params[:mode].presence_in(Chain::MODES.keys) || current_mode
      r = Chain::AnchorCheck.call(mode:, min_age: 0.seconds)
      AuditLog.record!("chain.audit", mode:, status: r.status, problems: r.problems.first(5))
      session[:chain_audit] = { "mode" => mode, "status" => r.status, "problems" => r.problems.first(10), "stats" => r.stats.stringify_keys }
      redirect_to ops_chain_path
    end
  end
end
