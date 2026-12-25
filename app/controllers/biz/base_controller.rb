module Biz
  class BaseController < ApplicationController
    before_action { authorize :biz, :access? }   # W6: BizPolicy (was require_merchant!)
    after_action :verify_authorized              # every merchant action must pass a policy
    helper_method :merchant
    private def merchant = current_user.merchant
  end
end
