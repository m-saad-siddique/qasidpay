# Disputes / chargebacks.
#
#   open    "dispute:<dp>:hold"   Dr merchant available (+ advance if short)  / Cr disputes:holds  amount
#   won     "dispute:<dp>:close"  Dr disputes:holds / Cr merchant available    amount   (funds reinstated)
#   lost    "dispute:<dp>:close"  Dr disputes:holds / Cr customer wallet        amount   (charge reversed)
#           "dispute:<dp>:fee"    Dr merchant available (+ advance) / Cr revenue:fees   Rs 500 fee
#
# Invariant (LedgerVerifier :dispute_holds): disputes:holds balance == SUM(open disputes).
# Sandbox magic (test mode): evidence text "winning_evidence" -> won, "losing_evidence" -> lost.
module DisputesService
  Error = Class.new(StandardError)
  RESPONSE_WINDOW = 7.days
  module_function

  def open!(intent:, reason:, opened_by: "customer", amount_minor: nil, note: nil)
    reason = Dispute::REASONS.include?(reason.to_s) ? reason.to_s : "general"
    dispute = Dispute.transaction(requires_new: true) do
      intent.lock!
      raise Error, "only paid payments can be disputed" unless %w[succeeded partially_refunded].include?(intent.status)
      amount = MinorUnits.parse!(amount_minor.presence || intent.refundable_minor)
      raise Error, "amount must be between 1 and #{intent.refundable_minor}" unless amount.between?(1, intent.refundable_minor)
      MerchantFunds.settle_first!(intent) if intent.merchant.instant_settlement?
      d = Dispute.create!(payment_intent: intent, merchant: intent.merchant, customer: intent.customer, mode: intent.mode, amount_minor: amount,
                          reason:, opened_by:, evidence_due_by: RESPONSE_WINDOW.from_now, evidence: note.present? ? { "customer_note" => note.to_s[0, 500] } : {})
      lines = MerchantFunds.take_lines(intent.merchant, intent.mode, amount) + [Ledger.credit(Books.dispute_holds(intent.mode), amount)]
      entry = Ledger.post!(kind: "dispute_hold", mode: intent.mode, reference: "dispute:#{d.public_id}:hold",
                           description: "Dispute opened · #{intent.public_id}", metadata: { payment_intent: intent.public_id, reason: }, lines:)
      d.update!(hold_entry_id: entry.id)
      Event.emit!("charge.dispute.created", mode: d.mode, merchant: d.merchant, data: d.as_api_json)
      Event.emit!("charge.dispute.funds_withdrawn", mode: d.mode, merchant: d.merchant, data: d.as_api_json)
      d
    end
    Notification.notify!(dispute.merchant.user || dispute.merchant.platform&.user, "dispute",
                         "Dispute opened: #{Books.fmt(dispute.amount_minor)}", "Respond by #{dispute.evidence_due_by.to_date} · #{reason.humanize}",
                         url: Rails.application.routes.url_helpers.biz_dispute_path(dispute.public_id))
    Notification.notify!(dispute.customer, "dispute", "Your dispute was filed", "#{intent.merchant.name} has until #{dispute.evidence_due_by.to_date} to respond.")
    dispute
  rescue ActiveRecord::RecordNotUnique
    raise Error, "this payment already has an open dispute"
  end

  def submit_evidence!(dispute:, evidence:, submit: true)
    clean = evidence.to_h.slice(*Dispute::EVIDENCE_FIELDS).transform_values { |v| v.to_s[0, 2000] }.reject { |_, v| v.blank? }
    Dispute.transaction(requires_new: true) do
      dispute.lock!
      raise Error, "dispute is #{dispute.status}" unless dispute.status == "needs_response"
      raise Error, "the response window has closed" if dispute.evidence_due_by.past?
      dispute.evidence = dispute.evidence.merge(clean)
      if submit
        dispute.status = "under_review"
        dispute.submitted_at = Time.current
      end
      dispute.save!
      Event.emit!("charge.dispute.updated", mode: dispute.mode, merchant: dispute.merchant, data: dispute.as_api_json)
    end
    if dispute.mode == "test" && submit
      text = clean.values.join(" ")
      return resolve!(dispute:, outcome: "won") if text.include?("winning_evidence")
      return resolve!(dispute:, outcome: "lost") if text.include?("losing_evidence")
    end
    dispute
  end

  # Merchant accepts (gives up) -> lost.
  def accept!(dispute:) = resolve!(dispute:, outcome: "lost")

  # Decided by the network/issuer (ops in the sandbox) or by the deadline job.
  def resolve!(dispute:, outcome:)
    raise ArgumentError, "outcome must be won or lost" unless %w[won lost].include?(outcome)
    Dispute.transaction(requires_new: true) do
      intent = PaymentIntent.lock.find(dispute.payment_intent_id)   # intent first, then dispute (same order as open!)
      dispute.lock!
      return dispute unless dispute.open?   # idempotent
      mode, m, amount = dispute.mode, dispute.merchant, dispute.amount_minor
      if outcome == "won"
        entry = Ledger.post!(kind: "dispute_won", mode:, reference: "dispute:#{dispute.public_id}:close",
          description: "Dispute won · funds reinstated", lines: [Ledger.debit(Books.dispute_holds(mode), amount), Ledger.credit(m.available_account(mode), amount)])
      else
        entry = Ledger.post!(kind: "dispute_lost", mode:, reference: "dispute:#{dispute.public_id}:close",
          description: "Dispute lost · #{intent.public_id} reversed to customer",
          lines: [Ledger.debit(Books.dispute_holds(mode), amount), Ledger.credit(intent.customer.wallet(mode), amount)])
        fee_lines = MerchantFunds.take_lines(m, mode, Dispute::FEE) + [Ledger.credit(Account.system!("revenue:fees", mode), Dispute::FEE)]
        Ledger.post!(kind: "dispute_fee", mode:, reference: "dispute:#{dispute.public_id}:fee", description: "Dispute fee", lines: fee_lines)
        intent.refunded_minor += amount   # the charge is reversed: it can't be refunded again
        intent.transition!(intent.refunded_minor == intent.amount_minor ? "refunded" : "partially_refunded")
        intent.save!
        dispute.fee_minor = Dispute::FEE
      end
      dispute.update!(status: outcome, closed_at: Time.current, close_entry_id: entry.id)
      Event.emit!("charge.dispute.closed", mode:, merchant: m, data: dispute.as_api_json)
      Event.emit!("charge.dispute.funds_reinstated", mode:, merchant: m, data: dispute.as_api_json) if outcome == "won"
      Notification.notify!(dispute.customer, "dispute", outcome == "lost" ? "Dispute resolved in your favour: #{Books.fmt(amount)} returned" : "Dispute closed: the merchant's evidence was accepted")
      dispute
    end
  end

  # Deadline passed without a response -> lost (as with card networks).
  def expire_overdue!(now: Time.current)
    Dispute.where(status: "needs_response").where("evidence_due_by < ?", now).find_each.count { |d| resolve!(dispute: d, outcome: "lost") }
  end
end
