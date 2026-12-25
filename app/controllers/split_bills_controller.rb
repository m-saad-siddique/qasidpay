class SplitBillsController < ApplicationController
  def new = (@recent = SplitBill.where(creator: current_user, mode: current_mode).order(id: :desc).limit(5))

  def create
    total = parse_rupees(params[:total]) or return redirect_to(new_split_bill_path, alert: "Enter the bill total.")
    split = SplitBillsService.create!(creator: current_user, mode: current_mode, total_minor: total, handles: params[:handles].to_s.split(/[\s,]+/),
                                      note: params[:note], include_me: params[:include_me] != "0")
    redirect_to split_bill_path(split.public_id), notice: "Requests sent."
  rescue SplitBillsService::Error => e
    redirect_to new_split_bill_path, alert: e.message
  end

  def show
    @split = SplitBill.find_by!(public_id: params[:id])
    authorize @split   # W6: SplitBillPolicy#show? (creator or an asked payer)
  end
end
