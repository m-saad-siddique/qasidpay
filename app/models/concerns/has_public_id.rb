# "plink_7Hq..." style ids: never expose sequential database ids in URLs or the API.
module HasPublicId
  extend ActiveSupport::Concern
  class_methods do
    def public_id_prefix(prefix, length = 18)
      before_validation(on: :create) { self.public_id ||= "#{prefix}_#{SecureRandom.alphanumeric(length)}" }
    end
  end
end
