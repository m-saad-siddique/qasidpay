require "test_helper"

# W6: property-based tests for the ledger. A hand-rolled generator (seeded, reproducible)
# builds random sequences of real operations - top-ups, P2P transfers, card-less payments
# to a daily and an instant-settlement merchant, partial and full refunds, instant
# settlement runs, FX conversions both ways, pot deposits/withdrawals - including ones that
# MUST fail (overdrafts, refunds above what is left). After every sequence the invariants
# must hold:
#   * trial balance (debits = credits) overall and per currency
#   * every cached balance = the sum of its postings (balance drift = 0)
#   * safeguarding: trust account >= what we owe, in PKR and in every foreign currency
#   * no wallet below zero; every refused operation left NO trace (no ghost rows/entries)
#   * instant settlement: every settled payment has exactly one settlement entry
# On a failure the sequence is SHRUNK (drop one op at a time while it still fails) and the
# seed + minimal sequence are printed, so the bug can be replayed:  SEED=<n> bin/rails test ...
class LedgerPropertyTest < ActiveSupport::TestCase
  RUNS = Integer(ENV.fetch("PROP_RUNS", 25))
  OPS = Integer(ENV.fetch("PROP_OPS", 30))
  INVARIANTS = %i[trial_balance trial_balance_per_currency balances safeguarding safeguarding_fx instant_settlement no_ghost_records w4_records_linked].freeze

  # ---- generator ----
  def gen_ops(rng, n)
    n.times.map do
      case rng.rand(100)
      when 0...12 then [:topup, rng.rand(3), (rng.rand(1..50_000) * 100)]
      when 12...32 then [:transfer, rng.rand(3), rng.rand(3), rng.rand(1..60_000) * 100 + rng.rand(100)]
      when 32...50 then [:pay, rng.rand(3), rng.rand(2), rng.rand(1..30_000) * 100 + rng.rand(100)]
      when 50...62 then [:refund, rng.rand(0..9), [nil, rng.rand(1..40_000) * 100].sample(random: rng)]
      when 62...70 then [:settle]
      when 70...82 then [:fx, rng.rand(3), %w[USD AED GBP EUR SAR].sample(random: rng), rng.rand(1..20_000) * 100, rng.rand(2).zero?]
      else              [:pot, rng.rand(3), rng.rand(2).zero? ? :deposit : :withdraw, rng.rand(1..20_000) * 100]
      end
    end
  end

  # ---- interpreter: runs ops against the real services; expected refusals are fine ----
  def run_ops(ops)
    users = 3.times.map { |i| user("Prop #{i}").tap { |u| fund(u, 20_000_00) } }
    daily = Factory.merchant(fee_bps: 250)
    instant = Factory.merchant(fee_bps: 150).tap { _1.update!(settlement_speed: "instant") }
    merchants = [daily, instant]
    paid = []
    pots = {}
    ops.each do |op|
      begin
        case op
        in [:topup, u, amt] then fund(users[u], amt)
        in [:transfer, a, b, amt] then a == b || TransfersService.send_money!(sender: users[a], recipient_handle: users[b].email_address, amount_minor: amt)
        in [:pay, c, m, amt]
          pi, = PaymentsService.create!(merchant: merchants[m], mode: "live", amount_minor: amt)
          pi = PaymentsService.confirm!(intent: pi, customer: users[c])
          paid << pi if pi.status == "succeeded"
        in [:refund, i, amt] then (pi = paid[i % [paid.size, 1].max]) && PaymentsService.refund!(intent: pi.reload, amount_minor: amt)
        in [:settle] then InstantSettlementService.settle_due!
        in [:fx, u, cur, amt, back]
          q = back ? FxService.quote!(user: users[u], mode: "live", sell_currency: cur, buy_currency: "PKR", sell_minor: [amt / 300, 100].max)
                   : FxService.quote!(user: users[u], mode: "live", sell_currency: "PKR", buy_currency: cur, sell_minor: amt)
          FxService.execute!(quote: q, user: users[u])
        in [:pot, u, dir, amt]
          pot = pots[u] ||= PotsService.create!(user: users[u], mode: "live", name: "Prop pot #{u}")
          dir == :deposit ? PotsService.deposit!(pot:, amount_minor: amt) : PotsService.withdraw!(pot:, amount_minor: amt)
        end
      rescue Ledger::InsufficientFunds, TransfersService::Rejected, PaymentsService::Error, FxService::Error, PotsService::Error => e
        @refusals += 1   # refused operations are part of the property: they must leave no trace
      rescue StandardError => e
        raise if e.class.name.start_with?("ActiveRecord::", "PG::", "Ledger::")   # crashes are bugs
        @refusals += 1
      end
    end
    users
  end

  # Runs ops inside a savepoint that is rolled back, returns the failing invariants (or []).
  def violations(ops)
    bad = []
    ActiveRecord::Base.transaction(requires_new: true) do
      @refusals = 0
      users = run_ops(ops)
      r = LedgerVerifier.call(mode: "live")
      bad = INVARIANTS.reject { |k| r.checks[k] != false }.map { |k| "#{k}: #{r.problems.grep(/#{k.to_s.split('_').first}/i).first(2).join('; ')}" }
      neg = Account.where(id: users.map { _1.wallet("live").id }).where("balance_minor < 0").pluck(:code)
      bad << "negative wallets #{neg}" if neg.any?
      raise ActiveRecord::Rollback
    end
    bad
  end

  def shrink(ops)
    loop do
      smaller = ops.each_index.lazy.map { |i| ops[0...i] + ops[i + 1..] }.find { |cand| violations(cand).any? }
      return ops unless smaller
      ops = smaller
    end
  end

  test "random operation sequences keep every ledger invariant (#{RUNS} runs x #{OPS} ops)" do
    base = Integer(ENV.fetch("SEED", Random.new_seed % 1_000_000))
    total_refusals = 0
    RUNS.times do |run|
      seed = base + run
      ops = gen_ops(Random.new(seed), OPS)
      bad = violations(ops)
      total_refusals += @refusals
      next if bad.empty?
      minimal = shrink(ops)
      flunk "ledger invariant broken (SEED=#{seed}): #{bad.join(' | ')}\nminimal sequence (#{minimal.size} ops): #{minimal.inspect}"
    end
    assert_operator total_refusals, :>, 0, "the generator must also produce operations that are refused"
  end

  test "the shrinker finds a minimal failing sequence (self-test with a planted bug)" do
    planted = ->(ops) { ops.count { _1.first == :settle } >= 2 && ops.any? { _1.first == :topup } ? ["planted"] : [] }
    ops = gen_ops(Random.new(7), 40) + [[:settle], [:topup, 0, 100], [:settle]]
    stub_singleton(self, :violations, planted) do
      minimal = shrink(ops)
      assert_equal 3, minimal.size, minimal.inspect
      assert_equal 2, minimal.count { _1.first == :settle }
    end
  end
end
