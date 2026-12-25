class PagesController < ApplicationController
  allow_unauthenticated_access
  layout "marketing", only: :home
  def home = (redirect_to wallet_path if authenticated?)
  def docs; end
end
