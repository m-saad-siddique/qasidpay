class ReconciliationJob < ApplicationJob
  queue_as :default
  def perform = Account::MODES.each { |m| ReconciliationService.run!(mode: m) }
end
