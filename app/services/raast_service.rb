# Bank transfers out on the (simulated) Raast instant rail: IBAN or Raast ID (mobile
# alias). Confirmation of payee: the bank returns the account title BEFORE we pay
# (BankClient POST /v1/raast/title); unverified beneficiaries can't be paid.
# Money: BankingService.start_payout!  Dr wallet / Cr payouts:in_flight -> bank callback
# completes (Dr in_flight / Cr bank:trust) or reverses it to the wallet.
module RaastService
  Error = Class.new(StandardError)
  # W8: the behaviour score refused this send (step-up asked, or blocked); `code` as in TransfersService.
  class Refused < Error
    attr_reader :code
    def initialize(code, msg) = (@code = code; super(msg))
  end
  module_function

  def add_beneficiary!(user:, nickname:, kind:, iban: nil, raast_alias: nil)
    iban = iban.to_s.gsub(/\s/, "").upcase.presence
    raast_alias = raast_alias.to_s.gsub(/\D/, "").presence
    b = user.beneficiaries.new(nickname:, kind:, iban: (iban if kind == "iban"), raast_alias: (raast_alias if kind == "alias"),
                               iban_masked: kind == "iban" ? BankingService.mask(iban) : "Raast #{raast_alias.to_s[0, 4]}•••#{raast_alias.to_s[-3..]}")
    raise Error, b.errors.full_messages.to_sentence unless b.valid?
    verify!(b)
    # W8: screen the account holder's name the bank returned (and the label the user gave it).
    # Any hit refuses the payee with a neutral message and opens a case for ops.
    hit = [b.account_title, nickname].compact_blank.map { SanctionsScreening.screen(_1) }.max_by(&:score)
    SanctionsScreening.record!(hit, context: "beneficiary", user:) if hit
    raise Error, SanctionsScreening::NEUTRAL if hit && !hit.clear?
    b.save!
    b
  end

  # Title fetch from the bank. Raises if the account doesn't exist.
  def verify!(beneficiary)
    res = BankClient.post("/v1/raast/title", { kind: beneficiary.kind, iban: beneficiary.iban, alias: beneficiary.raast_alias },
                          idempotency_key: "title-#{SecureRandom.uuid}")
    raise Error, "the bank could not find this account" unless res["found"]
    beneficiary.assign_attributes(account_title: res["title"], bank_name: res["bank"], verified_at: Time.current)
    beneficiary
  rescue BankClient::Error => e
    raise Error, "bank is not reachable right now (#{e.message[0, 60]})"
  end

  def daily_sent_minor(user, mode)
    BankTransfer.where(user:, mode:, kind: "raast", direction: "outbound").where.not(status: "failed").where(created_at: Time.current.all_day).sum(:amount_minor)
  end

  # `context`: the web caller's BehaviourRisk context (W8). Standing-order runs pass none: they were
  # scored and stepped up when the order was set up (ScheduledTransfersController), and run without a session.
  def send!(user:, beneficiary:, amount_minor:, mode:, context: nil)
    amount = MinorUnits.parse!(amount_minor)
    raise Error, "beneficiary is not verified" unless beneficiary.verified? && beneficiary.user_id == user.id
    raise Error, "complete KYC to send to banks" if user.kyc_tier.zero?
    raise Error, "your account is frozen" if user.frozen_account?
    raise Error, "amount must be at least Rs 1" if amount < 100
    raise Error, "above your per-transaction limit" if amount > user.limits[:per_txn]
    res = BankTransfer.transaction(requires_new: true) do
      Account.lock.find(user.wallet(mode).id)   # serialize this user's sends: the daily-limit check below is race-free
      # W8 behaviour score under the same lock (its velocity / last-hour reads are check-then-act too).
      # A refusal is RETURNED out of the savepoint, so the RiskAlert it wrote commits.
      risk = RiskEngine.assess_bank_payment(sender: user, amount_minor: amount, context:, beneficiary:)
      next risk if %i[block step_up].include?(risk.action)
      raise Error, "this would exceed your daily limit" if user.sent_today_minor + daily_sent_minor(user, mode) + amount > user.limits[:daily]
      bt = BankingService.start_payout!(source: user.wallet(mode), amount_minor: amount, iban: beneficiary.destination, mode:, user:, on_demand: true)
      bt.update!(kind: "raast", rail: "raast", beneficiary:)
      bt
    end
    if res.is_a?(RiskEngine::Decision)
      raise Refused.new("step_up_required", res.message) if res.action == :step_up
      raise Refused.new("risk_#{res.rule}", "Blocked by risk check: #{res.message}")
    end
    res
  rescue BankingService::Error => e
    raise Error, e.message
  end
end
