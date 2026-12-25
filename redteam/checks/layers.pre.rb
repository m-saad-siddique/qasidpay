# W8 layers suite: setup, run INSIDE web before redteam/suites/layers.rb (bin/redteam does it).
# FRESH merchants per run (names carry a run id) in the sandbox (test) book:
#   brk  - 120 paid Rs 1,000 payments: the mass-refund script trips its circuit breaker
#   dual - Rs 1,500,000 pending: large / structured payouts must be held for two ops people
# Prints ONE JSON line -> redteam/tmp/layers.pre.json.
MODE = "test"
RUN = SecureRandom.hex(4)
DIGEST = BCrypt::Password.create("redteam-pass-2026", cost: 4)
TRUST = Account.system!("bank:trust", MODE)
started = Time.current

def owner(key) = User.create!(email_address: "rt-ly-#{key}-#{RUN}@redteam.test", full_name: "RT layers #{key}", password_digest: DIGEST,
                              role: "merchant", kyc_tier: 2, created_at: 3.days.ago)

def merchant!(key)
  m = Merchant.create!(user: owner(key), name: "RT layers #{key} #{RUN}", fee_bps: 0, settlement_iban: "PK36SCBL0000001123456702", settlement_speed: "daily",
                       payout_schedule: "manual")
  m.pending_account(MODE)
  [m, Array.new(5) { ApiKey.issue!(merchant: m, mode: MODE).last }]
end

payer = User.create!(email_address: "rt-ly-payer-#{RUN}@redteam.test", full_name: "RT layers payer", password_digest: DIGEST, role: "customer", kyc_tier: 2, created_at: 30.days.ago)
Ledger.post!(kind: "topup", mode: MODE, reference: "redteam-fund:ly:#{RUN}", lines: [Ledger.debit(TRUST, 2_000_000_00), Ledger.credit(payer.wallet(MODE), 2_000_000_00)])
payer2 = User.create!(email_address: "rt-ly-payer2-#{RUN}@redteam.test", full_name: "RT layers payer 2", password_digest: DIGEST, role: "customer", kyc_tier: 2, created_at: 30.days.ago)
Ledger.post!(kind: "topup", mode: MODE, reference: "redteam-fund:ly2:#{RUN}", lines: [Ledger.debit(TRUST, 1_000_000_00), Ledger.credit(payer2.wallet(MODE), 1_000_000_00)])
pay = lambda do |m, amount, who = payer|
  pi, = PaymentsService.create!(merchant: m, mode: MODE, amount_minor: amount, description: "rt layers setup")
  PaymentsService.confirm!(intent: pi, customer: who).public_id
end

brk, brk_keys = merchant!(:brk)
brk_pis = Array.new(121) { pay.(brk, 1_000_00) }   # 120 for the mass refund (ly-b01) + 1 never touched (ly-b02)
dual, dual_keys = merchant!(:dual)
3.times { pay.(dual, 250_000_00) }
3.times { pay.(dual, 250_000_00, payer2) }   # Rs 1,500,000 pending (daily limits are per payer)

token = payer.sessions.create!(ip_address: "redteam", user_agent: "redteam", last_seen_at: Time.current).signed_id(purpose: :api, expires_in: 12.hours)
out = {
  run: RUN, mode: MODE, started_at: started.iso8601(6),
  limits: { refund_minor_10m: MerchantBreaker.refund_minor_10m, refunds_per_min: MerchantBreaker.refunds_per_min, dual_control_minor: DualControl.threshold_minor },
  brk: { id: brk.id, keys: brk_keys, pis: brk_pis },
  dual: { id: dual.id, keys: dual_keys, owner_email: dual.user.email_address, pending: dual.pending_account(MODE).current_balance_minor },
  payer: { id: payer.id, token: },
  setup_ms: ((Time.current - started) * 1000).round,
  # A real ledger-monitor freeze of the sandbox book (needs two human ops users to lift) makes every
  # test-mode payout 409; the payout attacks then SKIP and point at the ci-phase / real-thread tests.
  frozen: (MoneyOutFreeze.active?(MODE) rescue false)
}
puts JSON.generate(out)
