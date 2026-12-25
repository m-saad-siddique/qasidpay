module Ops
  class ConsolesController < BaseController
    def show
      m = current_mode
      stats = OpsStats.fetch(m)   # cached for 15 s (W3); verify/seal/reconcile below stay live
      @trust, @owed, @fees, @entries_count, @pending_bank = stats.values_at(:trust, :owed, :fees, :entries_count, :pending_bank)
      @blocks = LedgerBlock.where(mode: m).order(height: :desc).limit(6)
      @alerts = RiskAlert.includes(:user).order(id: :desc).limit(6)
      @recon = ReconciliationRun.where(mode: m).order(id: :desc).first
      @verify = session.delete(:verify_result)
    end

    def verify
      r = LedgerVerifier.call(mode: current_mode)
      AuditLog.record!("ledger.verified", ok: r.ok, problems: r.problems.first(5))
      session[:verify_result] = { "ok" => r.ok, "checks" => r.checks, "problems" => r.problems.first(10), "stats" => r.stats }
      redirect_to ops_console_path
    end

    def seal
      Ledger.seal!(mode: current_mode)
      redirect_to ops_console_path, notice: "Sealed pending entries into a new block."
    end

    def reconcile
      run = ReconciliationService.run!(mode: current_mode)
      redirect_to ops_console_path, notice: "Reconciliation: #{run.status} (#{run.matched} matched, #{run.mismatches.size} breaks)"
    rescue BankClient::Error => e
      redirect_to ops_console_path, alert: e.message
    end

    # Running settlement by hand is a four-eyes action now (see Ops::ApprovalsController).
    def settle
      redirect_to ops_approvals_path, notice: "Settlement runs need a second approver: request one here."
    end
  end
end
