module Api
  module V1
    module Mobile
      # Keyset-paginated wallet activity: ?limit=1..50&starting_after=<item id>.
      class ActivityController < BaseController
        def index
          wallet = @user.wallet(@mode)
          limit = params.fetch(:limit, 20).to_i.clamp(1, 50)
          before = params[:starting_after].presence&.then { Integer(_1, 10) }
          rows = ::Mobile::ActivityFeed.items(wallet, limit: limit + 1, before:)
          render json: { object: "list", data: rows.first(limit), has_more: rows.size > limit }
        end
      end
    end
  end
end
