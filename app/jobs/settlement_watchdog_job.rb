class SettlementWatchdogJob < ApplicationJob
  queue_as :default
  def perform = SettlementService.watchdog!
end
