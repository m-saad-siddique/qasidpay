module Api
  module V1
    module Mobile
      # One round trip for the home screen (mobile-optimised: preloaded, compact, ETag). Balances are
      # read from the ledger every time the ETag changes - the app never computes or caches money.
      class HomeController < BaseController
        def show
          wallet = @user.wallet(@mode)
          last_posting = wallet.postings.maximum(:id).to_i
          notes = @user.notifications.pick(Arel.sql("COUNT(*) FILTER (WHERE read_at IS NULL)"), Arel.sql("MAX(id)"))
          cards_at = @user.cards.where(mode: @mode).maximum(:updated_at).to_i
          key = ["mobile-home-v1", @user.id, @user.updated_at.to_i, @mode, wallet.balance_minor, last_posting, notes, cards_at, @device.risk_level, @device.cooling_off?]
          return unless render_if_stale?(key)

          render json: {
            user: { id: "usr_#{@user.id}", first_name: @user.first_name, full_name: @user.full_name, handle: @user.handle,
                    kyc_tier: @user.kyc_tier, email: @user.email_address },
            mode: @mode,
            balances: ::Mobile::ActivityFeed.balances(@user, @mode, wallet),
            activity: ::Mobile::ActivityFeed.items(wallet, limit: 10),
            people: @user.recent_contacts(6).map { person(_1) },
            unread_notifications: notes[0].to_i,
            cards: @user.cards.where(mode: @mode).where.not(status: "closed").order(:id).map { { id: "card_#{_1.id}", last4: _1.last4, status: _1.status, kind: _1.kind, label: _1.label } },
            limits: { per_txn_minor: @user.limits[:per_txn], daily_minor: @user.limits[:daily], sent_today_minor: @user.sent_today_minor },
            step_up_threshold_minor: STEP_UP,
            device: { id: @device.public_id, risk_level: @device.risk_level, cooling_off_until: @device.cooling_off_until&.iso8601 }
          }
        end
      end
    end
  end
end
