# W8 bots: how far FlowAnomaly has read a stream (transfers, payment_intents) - by id.
class FlowCursor < ApplicationRecord
  self.primary_key = "name"
end
