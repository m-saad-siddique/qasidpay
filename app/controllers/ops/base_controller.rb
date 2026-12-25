module Ops
  class BaseController < ApplicationController
    before_action { authorize :ops, :access? }   # W6: OpsPolicy (was require_ops!)
    after_action :verify_authorized
    layout "application"
  end
end
