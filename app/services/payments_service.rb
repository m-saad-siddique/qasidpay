# Merchant payments: create intent -> customer confirms -> money moves -> webhook.
#
# Sandbox "magic amounts" (test mode only), like card test numbers:
#   ...13 paisa -> declined (do_not_honor)
#   ...99 paisa -> blocked by risk
#
# W4 additions
#   capture_method "manual"  authorize now, capture later (Stripe/Adyen auth-and-capture):
#     authorize  "auth:<pi>"     Dr customer wallet  amount / Cr gateway:auth_holds amount
#     capture    "capture:<pi>"  Dr gateway:auth_holds held / Cr merchant pending take-fee
#                                / Cr revenue:fees fee / Cr customer wallet held-take (released)
#     void       "auth_void:<pi>" Dr gateway:auth_holds held / Cr customer wallet held
#     uncaptured authorizations are voided automatically after CAPTURE_WINDOW (CaptureExpiryJob)
#   payment links    a use is counted under the link's row lock (+ DB CHECK uses_count <= max_uses)
#   card payments    on-us QasidPay card: card controls + 3-D Secure (ThreeDsService) then the
#                    same wallet entry; a CardAuthorization row records it for the cardholder
#   destination charges (marketplace): ConnectService.transfer_for_charge! in the same transaction
#   refunds          reason + note; refused while a dispute is open; reverse connect transfers
module PaymentsService
  class Error < StandardError
    attr_reader :code, :http
    def initialize(code, msg, http = 402) = (@code = code; @http = http; super(msg))
  end

  CAPTURE_WINDOW = 7.days

  module_function

  def create!(merchant:, mode:, amount_minor:, description: nil, metadata: {}, capture_method: "automatic", payment_link: nil,
              application_fee_minor: 0, destination: nil, invoice: nil, customer_email: nil)
    amount_minor = MinorUnits.parse!(amount_minor)
    raise Error.new("amount_invalid", "amount must be between 100 and 100000000 (minor units)", 400) unless amount_minor.between?(100, 100_000_000)
    raise Error.new("parameter_invalid", "capture_method must be automatic or manual", 400) unless %w[automatic manual].include?(capture_method)
    raise Error.new("account_frozen", "this merchant account is frozen", 403) if merchant.frozen_merchant?
    app_fee = MinorUnits.parse!(application_fee_minor || 0)
    if destination
      raise Error.new("parameter_invalid", "transfer_data.destination must be one of your connected accounts", 400) unless destination.platform_id == merchant.id
      raise Error.new("parameter_invalid", "application_fee_amount must be between 0 and amount - processing fee", 400) unless app_fee.between?(0, amount_minor - merchant.fee_for(amount_minor))
    elsif app_fee.positive?
      raise Error.new("parameter_invalid", "application_fee_amount needs transfer_data.destination", 400)
    end
    raw, digest = PaymentIntent.issue_secret
    pi = PaymentIntent.create!(merchant:, mode:, amount_minor:, fee_minor: merchant.fee_for(amount_minor),
      description:, metadata: metadata.to_h.first(20).to_h, client_secret_digest: digest, capture_method:, payment_link:,
      application_fee_minor: app_fee, transfer_destination: destination, invoice:, customer_email:)
    [pi, "#{pi.public_id}_secret_#{raw}"]
  end

  # card: a QasidPay card (on-us) used at checkout; the cardholder is the customer.
  def confirm!(intent:, customer:, card: nil)
    failure = nil
    auth = nil
    PaymentIntent.transaction(requires_new: true) do
      intent.lock!   # SELECT ... FOR UPDATE on the intent: a second confirm waits, then sees "succeeded"
      return intent if %w[succeeded requires_capture].include?(intent.status) && intent.customer_id == customer.id   # idempotent retry
      raise Error.new("invalid_state", "payment is #{intent.status}", 409) unless %w[requires_payment requires_action].include?(intent.status)
      raise Error.new("account_frozen", "your account is frozen - contact support", 403) if customer.frozen_account?
      link = intent.payment_link_id && PaymentLink.lock.find(intent.payment_link_id)
      raise Error.new("link_unavailable", "this payment link is no longer available", 409) if link && !link.usable?

      intent.customer = customer
      intent.transition!("processing")
      failure = magic_failure(intent.amount_minor) if intent.mode == "test"
      card&.lock!   # daily-limit sum is read under the card lock
      failure ||= CardsService.control_failure(card, amount_minor: intent.amount_minor, merchant_name: intent.merchant.name, mcc: intent.merchant.mcc, channel: "online") if card
      # 3-D Secure is enforced HERE, not only in the checkout controller: no caller can skip it.
      failure ||= "authentication_required" if card && ThreeDsService.challenge_required?(card:, amount_minor: intent.amount_minor) && intent.metadata["three_ds"] != "passed"

      unless failure
        begin
          entry = post_payment!(intent, customer)
        rescue Ledger::InsufficientFunds
          failure = "insufficient_funds"
        end
      end

      if card
        auth = card.authorizations.create!(merchant_name: intent.merchant.name, mcc: intent.merchant.mcc, amount_minor: intent.amount_minor,
          channel: "online", payment_intent: intent, three_ds: intent.metadata["three_ds"] || "not_required",
          status: failure ? "declined" : (intent.capture_method == "manual" ? "held" : "captured"),
          captured_minor: failure || intent.capture_method == "manual" ? 0 : intent.amount_minor,
          decline_reason: failure, hold_entry: entry, expires_at: (CAPTURE_WINDOW.from_now if intent.capture_method == "manual"))
        intent.card = card
        intent.payment_method = "card"
      end

      if failure
        # Record the failed attempt (committed), then let the customer retry.
        intent.transition!("failed")
        intent.update!(failure_code: failure)
        Event.emit!("payment_intent.payment_failed", mode: intent.mode, merchant: intent.merchant, data: intent.as_api_json)
        intent.transition!("requires_payment")
        intent.metadata = intent.metadata.except("three_ds")   # a retry must pass 3-D Secure again
        intent.save!
      else
        link&.then { |l| use_link!(l, intent) }
        if intent.capture_method == "manual"
          intent.transition!("requires_capture")
          intent.update!(hold_entry_id: entry.id, amount_authorized_minor: intent.amount_minor, amount_capturable_minor: intent.amount_minor,
                         capture_before: CAPTURE_WINDOW.from_now, failure_code: nil)
          Event.emit!("payment_intent.amount_capturable_updated", mode: intent.mode, merchant: intent.merchant, data: intent.as_api_json)
          Notification.notify!(customer, "payment", "#{Books.fmt(intent.amount_minor)} reserved at #{intent.merchant.name}",
                               "Authorised - the merchant captures it when your order is ready.")
        else
          succeed!(intent, entry)
        end
      end
    end
    if failure
      RiskEngine.assess_card_decline(card, merchant_name: intent.merchant.name) if card
      raise Error.new(failure, failure.humanize)
    end
    after_commit_hooks(intent, customer)
    intent
  end

  def post_payment!(intent, customer)
    wallet = customer.wallet(intent.mode)
    if intent.capture_method == "manual"
      Ledger.post!(kind: "payment_auth", mode: intent.mode, reference: "auth:#{intent.public_id}",
        description: "Authorised · #{intent.merchant.name}",
        lines: [Ledger.debit(wallet, intent.amount_minor), Ledger.credit(Books.auth_holds(intent.mode), intent.amount_minor)])
    else
      Ledger.post!(kind: "payment", mode: intent.mode, reference: "payment:#{intent.public_id}",
        description: "Payment to #{intent.merchant.name}",
        lines: [Ledger.debit(wallet, intent.amount_minor),
                Ledger.credit(intent.merchant.pending_account(intent.mode), intent.amount_minor - intent.fee_minor),
                Ledger.credit(Account.system!("revenue:fees", intent.mode), intent.fee_minor)].reject { |l| l.amount.zero? })
    end
  end

  # Intent is locked, money has moved to the merchant: finish the state machine and
  # everything that must happen atomically with it.
  def succeed!(intent, entry)
    intent.transition!("succeeded")
    instant = intent.merchant.instant_settlement?
    intent.update!(journal_entry: entry, succeeded_at: Time.current, failure_code: nil, settlement_state: instant ? "due" : nil,
                   trace_context: Tracing.current_context)   # W6: the relayer's settlement continues this trace
    StructuredEvents.emit("payment.succeeded", payment_intent: intent.public_id, mode: intent.mode, merchant_id: intent.merchant_id,
                          amount_minor: intent.amount_minor, currency: intent.currency, instant:)
    ConnectService.transfer_for_charge!(intent) if intent.transfer_destination_id
    InvoicesService.mark_paid!(intent) if intent.invoice_id
    Event.emit!("payment_intent.succeeded", mode: intent.mode, merchant: intent.merchant, data: intent.as_api_json)
    Chain.notify! if instant   # wake the relayer: settle in the ledger + receipt on QasidChain
  end

  # Best-effort extras AFTER the payment committed (never fail a payment because of them).
  def after_commit_hooks(intent, customer)
    return unless intent.status == "succeeded"
    Notification.notify!(customer, "payment", "Paid #{Books.fmt(intent.amount_minor)} to #{intent.merchant.name}", intent.description)
    PotsService.round_up!(user: customer, spent_minor: intent.amount_minor, mode: intent.mode, reference: "roundup:#{intent.public_id}")
    BudgetService.check!(user: customer, mode: intent.mode, category: SpendingAnalytics.category_for(intent.merchant.mcc))
  rescue StandardError => e
    Rails.logger.warn("[payments] post-commit hook failed for #{intent.public_id}: #{e.class}: #{e.message}")
  end

  def use_link!(link, intent)
    link.uses_count += 1
    link.status = "completed" if link.max_uses && link.uses_count >= link.max_uses
    link.save!
    Event.emit!("payment_link.completed", mode: link.mode, merchant: link.merchant, data: link.as_api_json) if link.status == "completed"
  end

  def magic_failure(amount_minor)
    { 13 => "do_not_honor", 99 => "risk_blocked" }[amount_minor % 100]
  end

  # Capture all or part of an authorization. Idempotent: a second call returns the intent.
  def capture!(intent:, amount_minor: nil)
    PaymentIntent.transaction(requires_new: true) do
      intent.lock!
      return intent if intent.status == "succeeded" && intent.captured_at
      raise Error.new("invalid_state", "payment is #{intent.status}, only requires_capture can be captured", 409) unless intent.status == "requires_capture"
      held = intent.amount_capturable_minor
      take = MinorUnits.parse!(amount_minor || held)
      raise Error.new("amount_invalid", "amount_to_capture must be between 100 and #{held}", 400) unless take.between?([100, held].min, held)
      fee = intent.merchant.fee_for(take)
      app_fee = [intent.application_fee_minor, take - fee].min
      mode = intent.mode
      lines = [Ledger.debit(Books.auth_holds(mode), held),
               Ledger.credit(intent.merchant.pending_account(mode), take - fee),
               Ledger.credit(Account.system!("revenue:fees", mode), fee)]
      lines << Ledger.credit(intent.customer.wallet(mode), held - take) if take < held
      entry = Ledger.post!(kind: "payment_capture", mode:, reference: "capture:#{intent.public_id}",
                           description: "Payment to #{intent.merchant.name}", metadata: { authorized: held, captured: take },
                           lines: lines.reject { |l| l.amount.zero? })
      intent.update!(amount_minor: take, fee_minor: fee, application_fee_minor: app_fee, amount_capturable_minor: 0, captured_at: Time.current)
      CardAuthorization.where(payment_intent: intent, status: "held").update_all(status: "captured", captured_minor: take, final_entry_id: entry.id, updated_at: Time.current)
      succeed!(intent, entry)
      intent
    end.tap { |i| after_commit_hooks(i, i.customer) }
  end

  def cancel!(intent:, reason: "requested_by_customer")
    PaymentIntent.transaction(requires_new: true) do
      intent.lock!
      if intent.status == "requires_capture"
        held = intent.amount_capturable_minor
        entry = Ledger.post!(kind: "payment_auth_void", mode: intent.mode, reference: "auth_void:#{intent.public_id}",
          description: "Authorisation released · #{intent.merchant.name}",
          lines: [Ledger.debit(Books.auth_holds(intent.mode), held), Ledger.credit(intent.customer.wallet(intent.mode), held)])
        intent.amount_capturable_minor = 0
        CardAuthorization.where(payment_intent: intent, status: "held").update_all(status: reason == "expired" ? "expired" : "voided", final_entry_id: entry.id, updated_at: Time.current)
        Notification.notify!(intent.customer, "payment", "#{Books.fmt(held)} released by #{intent.merchant.name}", "The reserved amount is back in your wallet.")
      end
      intent.transition!("canceled")
      intent.metadata = intent.metadata.merge("cancellation_reason" => reason)
      intent.save!
      Event.emit!("payment_intent.canceled", mode: intent.mode, merchant: intent.merchant, data: intent.as_api_json)
      intent
    end
  rescue PaymentIntent::InvalidTransition
    raise Error.new("invalid_state", "cannot cancel a #{intent.status} payment", 409)
  end

  # Auto-void authorizations nobody captured in time (card networks expire holds too).
  def expire_uncaptured!(now: Time.current)
    PaymentIntent.where(status: "requires_capture").where("capture_before <= ?", now).pluck(:id).count do |id|
      cancel!(intent: PaymentIntent.find(id), reason: "expired")
      true
    rescue Error
      false
    end
  end

  # W8 layers: refund velocity is counted (and the breaker tripped) in its own short transaction on
  # the merchant's breaker row; only refundable payments count. Open breaker -> 409 refunds_paused.
  def admit_refund!(intent, amount_minor)
    return unless %w[succeeded partially_refunded].include?(intent.status) && LayersSchema.ready?
    remaining = intent.amount_minor - intent.refunded_minor
    amt = amount_minor.present? ? (MinorUnits.parse!(amount_minor) rescue nil) : remaining
    # requests the refund transaction refuses anyway (bad amount, open dispute) get that answer and
    # do not count towards the merchant's refund velocity
    return if amt.nil? || amt <= 0 || amt > remaining || intent.disputes.open_disputes.exists?
    MerchantBreaker.admit_refund!(merchant: intent.merchant, mode: intent.mode, amount_minor: amt)
  rescue MerchantBreaker::Open => e
    raise Error.new("refunds_paused", e.message, 409)
  end

  def refund!(intent:, amount_minor: nil, reason: "requested_by_customer", note: nil)
    reason = Refund::REASONS.include?(reason.to_s) ? reason.to_s : "other"
    admit_refund!(intent, amount_minor)   # W8 layers: merchant circuit breaker, BEFORE the refund transaction
    refund = PaymentIntent.transaction(requires_new: true) do
      intent.lock!
      amount = MinorUnits.parse!(amount_minor.presence || (intent.amount_minor - intent.refunded_minor))
      raise Error.new("invalid_state", "payment is #{intent.status}", 409) unless %w[succeeded partially_refunded].include?(intent.status)
      raise Error.new("charge_disputed", "this payment has an open dispute - respond to the dispute instead", 409) if intent.disputes.open_disputes.exists?
      raise Error.new("amount_invalid", "refund exceeds remaining amount", 400) if amount <= 0 || amount > intent.amount_minor - intent.refunded_minor

      refund = intent.refunds.create!(amount_minor: amount, status: "succeeded", reason:, note: note.to_s[0, 200].presence)
      ConnectService.reverse_for_refund!(intent:, refund:, amount:) if intent.connect_transfer
      begin
        # From the merchant's pending (daily) or settled (instant) balance; a shortfall is
        # advanced by us and becomes a merchant receivable (see InstantSettlementService).
        entry = InstantSettlementService.post_refund!(intent:, refund:, amount:)
      rescue Ledger::InsufficientFunds
        raise Error.new("merchant_balance_insufficient", "merchant balance is too low for this refund")
      end
      refund.update!(journal_entry: entry)
      intent.refunded_minor += amount
      intent.transition!(intent.refunded_minor == intent.amount_minor ? "refunded" : "partially_refunded")
      intent.save!
      Event.emit!("charge.refunded", mode: intent.mode, merchant: intent.merchant,
                  data: intent.as_api_json.merge(refund: { id: refund.public_id, amount:, reason: }))
      refund
    end
    Notification.notify!(intent.customer, "refund", "Refund #{Books.fmt(refund.amount_minor)} from #{intent.merchant.name}", reason.humanize)
    refund
  end
end
