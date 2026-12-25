module Ops
  class AuditsController < BaseController
    def show = @logs = AuditLog.includes(:user).order(id: :desc).limit(40)
  end
end
