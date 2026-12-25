module Api
  module V1
    class OpenapiController < BaseController
      def show = render(json: ApiSpec.document)
    end
  end
end
