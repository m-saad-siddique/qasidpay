# W5: navigation hubs. "Pay" gathers every way money moves (one tap each); "More" holds
# everything that is not a primary destination. No money logic here.
class HubsController < ApplicationController
  def pay
    @people = current_user.recent_contacts(10)
  end

  def more; end
end
