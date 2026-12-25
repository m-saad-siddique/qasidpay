# W12: one push per (device, notification). Sandbox provider = an inbox the app polls over the signed API;
# fcm/apns rows record the real provider's answer. The UNIQUE index makes the sweep idempotent.
class MobilePushMessage < ApplicationRecord
  belongs_to :mobile_device
  belongs_to :notification
end
