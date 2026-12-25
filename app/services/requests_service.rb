module RequestsService
  Error = Class.new(StandardError)
  module_function

  def create!(requester:, amount_minor:, mode:, note: nil, payer_handle: nil)
    payer = payer_handle.present? ? User.find_by_handle_or_contact(payer_handle) : nil
    raise Error, "No user #{payer_handle}" if payer_handle.present? && payer.nil?
    raise Error, "You can't request from yourself" if payer&.id == requester.id
    PaymentRequest.create!(requester:, payer:, amount_minor: MinorUnits.parse!(amount_minor), mode:, note:)
  end

  # Paying = a normal P2P transfer + marking the request paid, atomically.
  # `context`: the caller's BehaviourRisk context (W12 mobile). A risk refusal is RETURNED out of the
  # savepoint and raised after it, so the RiskAlert the risk engine wrote commits (as in TransfersService).
  def pay!(request:, payer:, context: nil)
    res = PaymentRequest.transaction(requires_new: true) do
      request.lock!
      raise Error, "This request is #{request.status}" unless request.payable?
      raise Error, "This request is for someone else" if request.payer && request.payer_id != payer.id
      begin
        t = TransfersService.send_money!(sender: payer, recipient_handle: request.requester.email_address,
                                         amount_minor: request.amount_minor, note: request.note.presence || "Request", mode: request.mode, context:)
      rescue TransfersService::Rejected => e
        next e
      end
      request.update!(status: "paid", transfer: t, payer:)
      t
    end
    raise res if res.is_a?(TransfersService::Rejected)
    res
  end
end
