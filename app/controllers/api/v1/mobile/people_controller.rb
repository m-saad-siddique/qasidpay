module Api
  module V1
    module Mobile
      # "Who is @bilal?" before sending. Exact match only (handle, email or phone) - no search, no
      # partial matches - and throttled per device (Rack::Attack) against directory harvesting.
      class PeopleController < BaseController
        def lookup
          q = params.require(:q).to_s.strip[0, 80]
          u = User.find_by_handle_or_contact(q)
          return render_error(404, "invalid_request", "Nobody found", code: "not_found") if u.nil? || u.closed? || u.id == @user.id
          render json: person(u)
        end
      end
    end
  end
end
