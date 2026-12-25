class ScansController < ApplicationController
  def show; end

  # Fallback when the camera can't be used: paste the link / @handle.
  def create
    input = params[:code].to_s.strip
    uri = URI.parse(input) rescue nil
    if uri&.host.present?
      return redirect_to(uri.request_uri) if [request.host, "localhost"].include?(uri.host)   # only our own links
      return redirect_to(scan_path, alert: "That QR isn't a QasidPay code")
    end
    user = User.find_by_handle_or_contact(input)
    user ? redirect_to(quick_pay_path(user.handle)) : redirect_to(scan_path, alert: "Nobody found for “#{input.truncate(30)}”")
  end
end
