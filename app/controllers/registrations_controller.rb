class RegistrationsController < ApplicationController
  allow_unauthenticated_access
  layout "auth"
  rate_limit to: 5, within: 10.minutes, only: :create, with: -> { redirect_to new_registration_path, alert: "Too many sign-ups from this network." }

  include PowGate   # W8 bots: sign-up is anonymous and creates rows + wallets: always a proof-of-work

  def new
    @user = User.new
    prepare_pow("signup", BotGuard.anon_pow_bits("signup", request.remote_ip))
  end

  def create
    bits = BotGuard.anon_pow_bits("signup", request.remote_ip)
    BotGuard.anon_hit!("signup", request.remote_ip)
    unless pow_passed?("signup", bits)
      @user = User.new(params.fetch(:user, {}).permit(:full_name, :email_address, :phone))
      @user.errors.add(:base, "One moment - this browser is being checked. Press the button again.")
      prepare_pow("signup", BotGuard.anon_pow_bits("signup", request.remote_ip))
      return render :new, status: :unprocessable_entity
    end
    @user = User.new(params.require(:user).permit(:full_name, :email_address, :phone, :cnic, :password))
    @user.kyc_tier = @user.cnic.present? ? 2 : 1
    # W8: sanctions / PEP screening before the account exists (neutral message on a block: no tipping-off)
    screening = SanctionsScreening.screen(@user.full_name, nationality: ("PK" if @user.cnic.present?))
    if screening.block?
      SanctionsScreening.record!(screening, context: "registration")
      @user.errors.add(:base, SanctionsScreening::NEUTRAL)
      return render(:new, status: :unprocessable_entity)
    end
    if @user.save
      SanctionsScreening.record!(screening, context: "registration", user: @user, subject: @user, freeze: true)
      Account::MODES.each { |m| @user.wallet(m) }
      start_new_session_for(@user)
      AuditLog.record!("user.signup", subject: @user.email_address, user: @user)
      redirect_to wallet_path, notice: "Welcome to QasidPay, #{@user.first_name}!"
    else
      prepare_pow("signup", BotGuard.anon_pow_bits("signup", request.remote_ip))
      render :new, status: :unprocessable_entity
    end
  rescue ActiveRecord::RecordNotUnique   # a parallel sign-up won the race for the same email/phone/CNIC
    @user.errors.add(:base, "An account with these details already exists.")
    prepare_pow("signup", BotGuard.anon_pow_bits("signup", request.remote_ip))
    render :new, status: :unprocessable_entity
  end
end
