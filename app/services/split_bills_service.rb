# Split a bill among friends: one PaymentRequest per payer (equal shares, the
# remainder paisa go to the first share). Paying a share = RequestsService.pay!
# (a normal P2P transfer, exactly once). "Who paid" = the requests' status.
module SplitBillsService
  Error = Class.new(StandardError)
  module_function

  def create!(creator:, mode:, total_minor:, handles:, note: nil, include_me: true)
    total = MinorUnits.parse!(total_minor)
    payers = Array(handles).map(&:to_s).map(&:strip).reject(&:blank?).uniq.map do |h|
      User.find_by_handle_or_contact(h) || raise(Error, "no QasidPay user #{h}")
    end.uniq(&:id)
    raise Error, "you can't split with yourself" if payers.any? { _1.id == creator.id }
    raise Error, "add 1 to 20 friends" unless payers.size.between?(1, 20)
    people = payers.size + (include_me ? 1 : 0)
    share, rem = total.divmod(people)
    raise Error, "each share must be at least Rs 1" if share < 100
    SplitBill.transaction(requires_new: true) do
      split = SplitBill.create!(creator:, mode:, total_minor: total, note: note.to_s[0, 140].presence)
      payers.each_with_index do |p, i|
        amt = share + (i.zero? && !include_me ? rem : 0)
        PaymentRequest.create!(requester: creator, payer: p, amount_minor: amt, mode:, note: "#{split.note || 'Split bill'} (your share)", split_bill: split)
      end
      split
    end.tap do |split|
      payers.each { |p| Notification.notify!(p, "request", "#{creator.first_name} split a bill with you", "Your share: #{Books.fmt(share)}", url: Rails.application.routes.url_helpers.split_bill_path(split.public_id)) }
    end
  end
end
