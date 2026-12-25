# Safety net for lost callbacks: ask the bank about transfers stuck in pending.
class BankStatusPollJob < ApplicationJob
  queue_as :default
  def perform
    BankTransfer.where(status: "pending").where.not(external_ref: nil).where("updated_at < ?", 20.seconds.ago).limit(200).each do |bt|
      res = BankClient.get("/v1/transfers/#{bt.external_ref}")
      BankingService.apply_bank_status!(external_ref: bt.external_ref, status: res["status"], reason: res["reason"]) if %w[completed failed].include?(res["status"])
    rescue BankClient::Error
      next
    end
  end
end
