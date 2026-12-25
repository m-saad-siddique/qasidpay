class SettlementJob < ApplicationJob
  queue_as :payments
  def perform(mode = "live") = SettlementService.run!(mode:)
end
