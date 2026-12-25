# W8 layers: rollout guard. New code may run before `bin/dlock docker compose run --rm migrate` has
# added the W8 layers tables (expand-then-contract deploys: code first, schema second must never
# break money movement). Until the schema is there, the new controls are skipped (logged once);
# afterwards they are mandatory. Re-checked every 30 s while missing, cached forever once present.
#
# W8 load (docs/upgrade/W8-parts/load.md): "missing" must mean a COMPLETED check said so. The first
# version stamped @checked_at BEFORE its query ran, so every other thread that arrived during a
# boot-time check (slow DB, busy host) got `false` for 30 s: Ledger.post! skipped the signed audit
# record (17 unaudited entries across 3 web restarts in the chaos drill -> verifier red, LedgerMonitor
# freeze), and the money-out freeze / breaker checks were skipped too - fail-open at every boot.
# Now an unknown state runs the check (cheap, a few times per process at most).
module LayersSchema
  module_function

  def ready?
    return true if @ready
    now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    return false if @ready == false && @checked_at > now - 30   # a finished check said "not migrated"
    r = ActiveRecord::Base.connection.select_value("SELECT to_regclass('public.ledger_audit_seals') IS NOT NULL AND EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'bank_transfers' AND column_name = 'on_demand')") == true
    @checked_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)   # stamped AFTER the answer exists
    @ready = r
    Rails.logger.warn("[w8-layers] schema not migrated yet - controls inactive until `docker compose run --rm migrate`") unless r
    r
  end

  def reset! = (@ready = nil; @checked_at = nil)   # tests
end
