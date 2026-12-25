# Instant settlement: a merchant with settlement_speed "instant" owns each payment's
# net amount seconds after the customer pays, with a final on-chain receipt.
#
# Entries (all amounts paisa, every leg its own deterministic reference):
#
#  settle   "settle:instant:<pi>"   Dr merchant:pending   net
#                                   Cr merchant:settled   net - r
#                                   Cr merchant:receivable r          (r = what the merchant owed us)
#                                   Dr capital:advances    r  / Cr bank:trust r   (our advance comes back)
#
#  refund   "refund:<re>"           Dr merchant:settled (or :pending for daily merchants)  up to its balance
#                                   Dr merchant:receivable s          (s = shortfall: merchant now owes us)
#                                   Dr bank:trust s / Cr capital:advances s     (we fund the shortfall)
#                                   Cr customer wallet    amount
#           (W8: refused when the merchant's receivable would exceed REFUND_ADVANCE_LIMIT_MINOR)
#
# Safeguarding: every leg changes "owed to customers+merchants" and bank:trust by the
# same amount (see the capital legs), so trust >= owed stays true. Settlement never
# waits for the chain: the ledger is the book of record; the chain receipt
# (chain_settlements) is queued in the same DB transaction and written by the relayer.
module InstantSettlementService
  module_function

  # Called by the relayer (LISTEN/NOTIFY, ~ms after a payment) and by the safety-net job.
  #
  # W3: micro-batches. Up to BATCH due payments are settled in ONE database transaction:
  # one commit (WAL flush) and one hold of the merchant's balance locks instead of one per
  # payment. Each payment still gets its own entry with its own deterministic reference
  # ("settle:instant:<pi>") inside its own savepoint, so one failure never blocks the
  # others and a retry can never settle twice. Intents are claimed FOR UPDATE SKIP LOCKED
  # up front (a concurrent refund holding one is simply skipped and picked up next time),
  # so the batch never waits on an intent lock while holding account locks: no deadlock.
  BATCH = 50
  REFUND_ADVANCE_LIMIT_MINOR = 10_000_00   # W8: Rs 10,000 of refunds we fund for a merchant at most (see post_refund!)

  def settle_due!(limit: 500, batch: BATCH, older_than: nil, skip_busy: false)
    scope = PaymentIntent.where(settlement_state: "due")
    scope = scope.where(succeeded_at: ...older_than.ago) if older_than
    ids = scope.order(:id).limit(limit).pluck(:id)
    ids.each_slice(batch).sum { |slice| settle_batch!(slice, skip_busy:) }
  end

  # W6: the safety net (ChainSweepJob) must never queue behind the relayer. The relayer
  # settles within milliseconds; the sweep only takes payments due for longer than a grace
  # window (SWEEP_GRACE, or none when no relayer holds the leader lock) and skip_busy: a
  # merchant whose balance locks (row locks on settled/receivable + the advisory lock on the
  # hot pending account) are held by someone else is skipped, never waited for. Its payments
  # stay "due" and are settled by whoever holds the locks or by the next pass: no double work
  # (intents are claimed SKIP LOCKED, references are unique), no lost settlement (nothing is
  # ever marked without its entry), no lock waits (measured: ~400 lock-wait log lines under
  # load before, docs/evidence/W6-sweep-locks.txt).
  SWEEP_GRACE = 15.seconds

  def sweep!(limit: 2_000)
    grace = Chain::Relayer.leader_alive? ? SWEEP_GRACE : nil
    settle_due!(limit:, older_than: grace, skip_busy: true)
  end

  def settle_batch!(ids, skip_busy: false)
    # W6: make sure every merchant's balance accounts EXIST before the batch transaction.
    # Created lazily inside it, a new merchant's first settlement by the relayer and by the
    # sweep could each hold one uncommitted account row and wait on the other's unique-index
    # entry (deadlock, found by w6_sweep_test). Outside a transaction the create commits at once.
    ensure_merchant_accounts!(ids) unless PaymentIntent.connection.transaction_open?
    PaymentIntent.transaction(requires_new: true) do
      intents = PaymentIntent.where(id: ids, settlement_state: "due").order(:id).lock("FOR UPDATE SKIP LOCKED")
                             .includes(:merchant).to_a
      # Per merchant + mode: look the balance accounts up once and lock them once, in the
      # batch transaction itself (outside the per-payment savepoints, so a rolled-back
      # payment never drops the lock the next one relies on).
      accounts = intents.map { [_1.merchant, _1.mode] }.uniq.to_h { |m, mode| [[m.id, mode], merchant_accounts(m, mode)] }
      if skip_busy
        busy = accounts.reject { |_, accs| try_lock_merchant_balances!(*accs) }.keys
        intents.reject! { busy.include?([_1.merchant_id, _1.mode]) }
      else
        lock_merchant_balances!(*accounts.values.flat_map { |_, settled, receivable| [settled, receivable] })
      end
      intents.sort_by { [_1.merchant_id, _1.id] }.count do |intent|
        settle_one_in_batch(intent, accounts.fetch([intent.merchant_id, intent.mode]))
      end
    end
  end

  # Non-blocking version of the locks settle_locked! needs: true only if ALL were taken.
  # (Locks taken on a "false" stay until the batch commits - harmless, nothing waits on them long.)
  def try_lock_merchant_balances!(pending, settled, receivable)
    want = [settled.id, receivable.id].uniq
    got = Account.where(id: want).order(:id).lock("FOR UPDATE SKIP LOCKED").pluck(:id)
    return false unless got.sort == want.sort
    # uncached: jobs and tests run with Active Record's query cache on, and a cached "false"
    # from an earlier try would make the merchant look busy forever (found by w6_sweep_test).
    Account.uncached { Account.connection.select_value(Account.sanitize_sql_array(["SELECT pg_try_advisory_xact_lock(?, 0)", pending.id])) }
  end

  def settle_one_in_batch(intent, accounts)
    # W6: continue the payment's trace (web confirm -> NOTIFY -> relayer) when it was sampled.
    Tracing.with_parent(intent.trace_context, "instant_settlement.settle", attributes: { "qasidpay.payment_intent" => intent.public_id }) do
      PaymentIntent.transaction(requires_new: true) { settle_locked!(intent, accounts:) }
    end
    true
  rescue Ledger::InsufficientFunds => e
    Rails.logger.error("[settlement] #{intent.public_id} cannot settle yet: #{e.message}")
    false
  end

  def ensure_merchant_accounts!(ids)
    PaymentIntent.where(id: ids).distinct.pluck(:merchant_id, :mode).each do |mid, mode|
      merchant_accounts(Merchant.find(mid), mode)
    end
  end

  def merchant_accounts(m, mode) = [m.pending_account(mode), m.settled_account(mode), m.receivable_account(mode)]

  # Idempotent: returns true only when THIS call settled the payment.
  def settle!(intent)
    PaymentIntent.transaction(requires_new: true) do
      intent.lock!
      next false unless intent.settlement_state == "due"
      settle_locked!(intent)
      true
    end
  rescue Ledger::InsufficientFunds => e
    # Only possible if pending was drained by refunds of older daily-settled payments.
    Rails.logger.error("[settlement] #{intent.public_id} cannot settle yet: #{e.message}")
    false
  end

  # Caller holds the intent row lock inside a transaction.
  # accounts: [pending, settled, receivable] already looked up AND locked by the caller
  # (settle_batch! does it once per merchant instead of once per payment).
  def settle_locked!(intent, accounts: nil)
    m, mode = intent.merchant, intent.mode
    net = intent.amount_minor - intent.fee_minor
    if accounts
      pending, settled, receivable = accounts
    else
      pending, settled, receivable = merchant_accounts(m, mode)
      lock_merchant_balances!(settled, receivable)
    end
    owed = receivable.reload.balance_minor
    r = [owed, net].min

    lines = [Ledger.debit(pending, net)]
    lines << Ledger.credit(settled, net - r) if net > r
    if r.positive?
      lines += [Ledger.credit(receivable, r),
                Ledger.debit(Account.system!("capital:advances", mode), r), Ledger.credit(Account.system!("bank:trust", mode), r)]
    end
    entry = Ledger.post!(kind: "settlement_instant", mode:, reference: "settle:instant:#{intent.public_id}",
                         description: "Instant settlement to #{m.name}", metadata: { payment_intent: intent.public_id, recovered: r },
                         lines:)
    now = Time.current
    intent.update_columns(settlement_state: "settled", settled_at: now, settlement_entry_id: entry.id, updated_at: now)
    queue_receipt!(kind: "instant", merchant: m, mode:, entry:, amount: net, intent:, origin_at: intent.succeeded_at)
    Event.emit!("payment_intent.settled", mode:, merchant: m,
                data: intent.as_api_json.merge(settlement: { amount: net, recovered: r, reference: entry.reference }))
    entry
  end

  # Refund money source, used by PaymentsService.refund! (intent locked, inside its transaction).
  def post_refund!(intent:, refund:, amount:)
    m, mode = intent.merchant, intent.mode
    settle_locked!(intent) if intent.settlement_state == "due"   # settle first, then claw back
    instant = intent.settlement_state == "settled"
    receivable = m.receivable_account(mode)
    if instant
      primary = m.settled_account(mode)
      lock_merchant_balances!(primary, receivable)
      available = primary.reload.balance_minor
    else
      primary = m.pending_account(mode)   # hot account: same advisory lock Ledger.post! takes (re-entrant)
      lock_merchant_balances!(receivable)
      Account.connection.execute(Account.sanitize_sql_array(["SELECT pg_advisory_xact_lock(?, 0)::text", primary.id]))
      available = primary.current_balance_minor
    end
    from_primary = [[available, 0].max, amount].min
    short = amount - from_primary
    # W8: we advance a refund shortfall only up to REFUND_ADVANCE_LIMIT_MINOR per merchant
    # (receivable read under its row lock, taken above). Before, a merchant that had cashed
    # out could refund every past payment and make us fund all of it (redteam mr-01). Like
    # Adyen/Stripe, a refund beyond balance + allowance is refused; chargebacks
    # (MerchantFunds.take_lines) are imposed by the network and are not capped.
    if short.positive? && receivable.reload.balance_minor + short > REFUND_ADVANCE_LIMIT_MINOR
      raise Ledger::InsufficientFunds, "refund needs an advance of #{short}; merchant already owes #{receivable.balance_minor} (limit #{REFUND_ADVANCE_LIMIT_MINOR})"
    end

    lines = []
    lines << Ledger.debit(primary, from_primary) if from_primary.positive?
    if short.positive?
      lines += [Ledger.debit(receivable, short),
                Ledger.debit(Account.system!("bank:trust", mode), short), Ledger.credit(Account.system!("capital:advances", mode), short)]
    end
    lines << Ledger.credit(intent.customer.wallet(mode), amount)
    entry = Ledger.post!(kind: "refund", mode:, reference: "refund:#{refund.public_id}",
                         description: "Refund from #{m.name}", lines:,
                         metadata: { payment_intent: intent.public_id, from_balance: from_primary, advanced: short })
    queue_receipt!(kind: "refund", merchant: m, mode:, entry:, amount:, intent:, origin_at: entry.created_at) if instant
    entry
  end

  # Daily batch for "daily" merchants: recover what they owe us, return the rest for payout.
  def recover_receivable_from_pending!(merchant:, mode:, business_date:)
    receivable, pending = merchant.receivable_account(mode), merchant.pending_account(mode)
    Account.transaction(requires_new: true) do
      lock_merchant_balances!(receivable)
      Account.connection.execute(Account.sanitize_sql_array(["SELECT pg_advisory_xact_lock(?, 0)::text", pending.id]))
      r = [receivable.reload.balance_minor, pending.current_balance_minor].min
      next 0 unless r.positive?
      Ledger.post!(kind: "receivable_recovery", mode:, reference: "settle:recover:#{merchant.public_id}:#{business_date}",
                   description: "Recovered advance from #{merchant.name}",
                   lines: [Ledger.debit(pending, r), Ledger.credit(receivable, r),
                           Ledger.debit(Account.system!("capital:advances", mode), r), Ledger.credit(Account.system!("bank:trust", mode), r)])
      r
    end
  rescue Ledger::DuplicateReference
    0
  end

  def queue_receipt!(kind:, merchant:, mode:, entry:, amount:, intent: nil, origin_at: nil)
    Chain::Settlement.create!(chain_id: Chain.chain_id, reference: entry.reference, ref_hash: Chain.ref_hash(mode, entry.reference),
                              kind:, mode:, merchant:, merchant_hash: Chain.merchant_hash(merchant), payment_intent: intent,
                              journal_entry: entry, amount_minor: amount, ledger_at: entry.created_at, origin_at:)
    Chain.notify!
  end

  # Both merchant balance rows in ascending id order (rule 5). Only settlement and
  # refund flows touch these two accounts, and they always lock them first.
  def lock_merchant_balances!(*accounts)
    Account.where(id: accounts.map(&:id)).order(:id).lock("FOR UPDATE").pluck(:id)
  end
end
