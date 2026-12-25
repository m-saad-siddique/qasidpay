# W8 layers - cost of the new controls on the running stack (sandbox book). Run inside web:
#   docker compose exec -T web sh -c 'cat > /tmp/m.rb && bin/rails runner /tmp/m.rb' < script/perf/w8_layers_measure.rb
# Prints ONE JSON line (-> docs/evidence/W8-layers-controls-measure.json):
#   ledger_post   A/B, interleaved: Ledger.post! with the per-entry audit record vs without (the
#                 record! call stubbed out in THIS process only), 4 rounds x 150 posts each. Every
#                 round runs inside ONE transaction that is ROLLED BACK: a committed entry without its
#                 audit record is exactly what the live monitor freezes money out for (it did, the
#                 first time this script committed its "without" rounds). Commit cost is the same in
#                 both arms, so the difference is the audit's own cost.
#   monitor       LedgerMonitor.run! ms for the entries just written (+ an idle run)
#   seal          LedgerAudit.seal! ms (one vault ed25519 signature per batch)
#   verifier      LedgerAudit.check ms (the verifier's new audit_chain check)
MODE = "test"
trust = Account.system!("bank:trust", MODE)
u = User.find_or_create_by!(email_address: "rt-perf-layers@redteam.test") { |x| x.assign_attributes(full_name: "RT perf layers", password: SecureRandom.hex(12), kyc_tier: 2) }
w = u.wallet(MODE)
mono = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
post = ->(n) { n.times { Ledger.post!(kind: "topup", mode: MODE, reference: "perf-layers:#{SecureRandom.hex(8)}", lines: [Ledger.debit(trust, 1_00), Ledger.credit(w, 1_00)]) } }
orig = LedgerAudit.method(:record!)
LedgerAudit.mac_key   # warm the key (first use asks the vault once)
ActiveRecord::Base.transaction { post.(20); raise ActiveRecord::Rollback }   # warm-up
post.(20)             # a few committed (audited) entries for the monitor / seal timings
rounds = { on: [], off: [] }
4.times do
  %i[on off].each do |mode|
    LedgerAudit.define_singleton_method(:record!) { |*_a, **_k| nil } if mode == :off
    ActiveRecord::Base.transaction do
      t = mono.()
      post.(150)
      rounds[mode] << ((mono.() - t) * 1000 / 150).round(3)
      raise ActiveRecord::Rollback
    end
    LedgerAudit.define_singleton_method(:record!, orig) if mode == :off
  end
end
mon_t = mono.(); mon = LedgerMonitor.run!(mode: MODE); mon_ms = ((mono.() - mon_t) * 1000).round(1)
idle_t = mono.(); idle = LedgerMonitor.run!(mode: MODE); idle_ms = ((mono.() - idle_t) * 1000).round(1)
seal_t = mono.(); seal = LedgerAudit.seal!(mode: MODE); seal_ms = ((mono.() - seal_t) * 1000).round(1)
chk_t = mono.(); ok, problems, stats = LedgerAudit.check(mode: MODE); chk_ms = ((mono.() - chk_t) * 1000).round(1)
med = ->(a) { a.sort[a.size / 2] }
puts JSON.generate(
  measured_at: Time.current.utc.iso8601, host_load: (File.read("/proc/loadavg").split.first(3).join(" ") rescue nil),
  ledger_post_ms_per_entry: { with_audit: rounds[:on], without_audit: rounds[:off], median_with: med.(rounds[:on]), median_without: med.(rounds[:off]),
                              overhead_ms: (med.(rounds[:on]) - med.(rounds[:off])).round(3) },
  monitor: { ms_after_writes: mon_ms, new_entries: mon[:stats][:new_entries], ok: mon[:ok], idle_ms:, idle_new: idle[:stats][:new_entries] },
  seal: { ms: seal_ms, records: seal&.records_count, signer: seal&.signer },
  audit_check: { ms: chk_ms, ok:, records: stats[:records], seals: stats[:seals], problems: problems.first(3) }
)
