# Standing orders / scheduled payments. Exactly once per run date: the run row has
# UNIQUE (scheduled_transfer_id, run_on) and is inserted in the same transaction as
# the money movement, so a retried or doubled job can never pay twice.
module ScheduledTransfersService
  Error = Class.new(StandardError)
  # W8: the behaviour score refused setting up this order (`code` step_up_required / risk_behaviour).
  class Refused < Error
    attr_reader :code
    def initialize(code, msg) = (@code = code; super(msg))
  end
  module_function

  # W8: the order is the payer's consent, so it is stepped up and scored when it is SET UP (web
  # ScheduledTransfersController passes `context`): the runs happen in a job with no session and are
  # not re-scored, like SCA for a series of payments to the same payee and amount (PSD2 RTS art. 14).
  # The runs still go through the limits, MoneyOutFreeze, DualControl and the P2P velocity rules.
  def create!(user:, mode:, amount_minor:, frequency:, start_on:, beneficiary: nil, recipient_handle: nil, end_on: nil, note: nil, context: nil)
    recipient = recipient_handle.present? ? User.find_by_handle_or_contact(recipient_handle) : nil
    raise Error, "no QasidPay user #{recipient_handle}" if recipient_handle.present? && !recipient
    raise Error, "choose a payee" unless beneficiary || recipient
    raise Error, "beneficiary is not verified" if beneficiary && !beneficiary.verified?
    raise Error, "you can't pay yourself" if recipient&.id == user.id
    if context
      amount = MinorUnits.parse!(amount_minor)
      risk = ActiveRecord::Base.transaction(requires_new: true) do
        BehaviourRisk.serialize!(user)
        beneficiary ? RiskEngine.assess_bank_payment(sender: user, amount_minor: amount, context:, beneficiary:)
                    : RiskEngine.assess_behaviour(sender: user, recipient:, amount_minor: amount, context:)
      end
      raise Refused.new("step_up_required", risk.message) if risk.action == :step_up
      raise Refused.new("risk_#{risk.rule}", "Blocked by risk check: #{risk.message}") if risk.action == :block
    end
    start = Date.parse(start_on.to_s)
    raise Error, "start date can't be in the past" if start < Date.current
    user.scheduled_transfers.create!(mode:, amount_minor: MinorUnits.parse!(amount_minor), frequency:, next_run_on: start, end_on: end_on.presence && Date.parse(end_on.to_s),
                                     beneficiary:, recipient:, note: note.to_s[0, 140].presence)
  rescue Date::Error
    raise Error, "invalid date"
  rescue ActiveRecord::RecordInvalid, ActiveRecord::StatementInvalid => e
    raise Error, e.message.split(":").last.strip[0, 120]
  end

  def run_due!(today: Date.current)
    ScheduledTransfer.where(status: "active").where("next_run_on <= ?", today).pluck(:id).count { |id| run!(ScheduledTransfer.find(id), today:) }
  end

  def run!(so, today: Date.current)
    ScheduledTransfer.transaction(requires_new: true) do
      so.lock!
      next false unless so.status == "active" && so.next_run_on <= today
      run = so.runs.create!(run_on: so.next_run_on, status: "running")
      begin
        ref = ScheduledTransfer.transaction(requires_new: true) do
          if so.beneficiary
            RaastService.send!(user: so.user, beneficiary: so.beneficiary, amount_minor: so.amount_minor, mode: so.mode).public_id
          else
            TransfersService.send_money!(sender: so.user, recipient_handle: so.recipient.email_address, amount_minor: so.amount_minor,
                                         note: so.note.presence || "Standing order", mode: so.mode).public_id
          end
        end
        run.update!(status: "completed", result_ref: ref)
        Notification.notify!(so.user, "standing_order", "Standing order paid #{Books.fmt(so.amount_minor)} to #{so.payee_label}")
      rescue RaastService::Error, TransfersService::Rejected => e
        run.update!(status: "failed", error: e.message[0, 200])
        so.last_error = e.message[0, 200]
        Notification.notify!(so.user, "standing_order", "Standing order to #{so.payee_label} failed", e.message)
      end
      so.runs_count += 1
      nxt = so.frequency == "once" ? nil : so.advance(so.next_run_on)
      if nxt.nil? || (so.end_on && nxt > so.end_on)
        so.status = "completed"
      else
        so.next_run_on = nxt
      end
      so.save!
      true
    end
  rescue ActiveRecord::RecordNotUnique
    false
  end
end
