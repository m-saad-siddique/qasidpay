class Current < ActiveSupport::CurrentAttributes
  attribute :session, :ip_address, :request_id
  attribute :mobile_device   # W12: the signed-request device (mobile API); no Session row there

  def user = session&.user || mobile_device&.user
end
