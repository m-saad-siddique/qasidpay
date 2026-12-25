class ModesController < ApplicationController
  def update
    session[:mode] = params[:mode].presence_in(Account::MODES) || "live"
    redirect_back fallback_location: wallet_path
  end
end
