module Api
  module V1
    module Mobile
      # Cards: list, reveal (biometric ALWAYS; PAN + dynamic CVV, never cached, audited), freeze /
      # unfreeze (unfreeze = presence), controls (raising exposure = presence).
      class CardsController < BaseController
        before_action :load_card, except: :index

        def index
          cards = @user.cards.where(mode: @mode).where.not(status: "closed").order(:id).to_a
          render json: { object: "list", data: cards.map { card_json(_1) } }
        end

        def reveal
          return if require_presence!("Confirm to show your card details")
          AuditLog.record!("card.details_viewed", subject: @card.last4, user: @user, device: @device.public_id, channel: "mobile")
          window_end = Time.at((Time.now.to_i / 3600 + 1) * 3600)
          render json: { id: "card_#{@card.id}", pan: @card.pan, exp_month: @card.exp_month, exp_year: @card.exp_year,
                         cvv: @card.dynamic_cvv, cvv_expires_at: window_end.to_i }
        end

        def freeze
          @card.update!(status: "frozen") if @card.status == "active"
          AuditLog.record!("card.freeze_toggled", subject: @card.last4, user: @user, status: @card.status, channel: "mobile")
          render json: card_json(@card)
        end

        def unfreeze
          return if require_presence!("Confirm to unfreeze your card")
          @card.update!(status: "active") if @card.frozen_card?
          AuditLog.record!("card.freeze_toggled", subject: @card.last4, user: @user, status: @card.status, channel: "mobile")
          render json: card_json(@card)
        end

        def update
          changes = {}
          if params.key?(:daily_limit_minor)
            changes[:daily_limit_minor] = amount_param(:daily_limit_minor)
          end
          %i[online_enabled atm_enabled contactless_enabled].each { |k| changes[k] = ActiveModel::Type::Boolean.new.cast(params[k]) if params.key?(k) }
          if raises_exposure?(changes)
            return if require_presence!("Confirm to raise your card limits")
          end
          @card.update!(changes)
          AuditLog.record!("card.controls_changed", subject: @card.last4, user: @user, daily_limit: @card.daily_limit_minor, online: @card.online_enabled,
                                                    atm: @card.atm_enabled, contactless: @card.contactless_enabled, channel: "mobile")
          render json: card_json(@card)
        end

        private

        def load_card
          id = params[:id].to_s.delete_prefix("card_")
          @card = @user.cards.where(mode: @mode).where.not(status: "closed").find(Integer(id, 10))
        end

        # More money can leave: a higher (or removed) daily limit, or a channel switched on.
        def raises_exposure?(c)
          return true if c.key?(:daily_limit_minor) && c[:daily_limit_minor] > @card.daily_limit_minor
          %i[online_enabled atm_enabled contactless_enabled].any? { |k| c[k] == true && @card[k] != true }
        end

        def card_json(c)
          { id: "card_#{c.id}", last4: c.last4, status: c.status, kind: c.kind, label: c.label, exp_month: c.exp_month, exp_year: c.exp_year,
            daily_limit_minor: c.daily_limit_minor, online_enabled: c.online_enabled, atm_enabled: c.atm_enabled,
            contactless_enabled: c.contactless_enabled, spent_today_minor: c.spent_today_minor }
        end
      end
    end
  end
end
