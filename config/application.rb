require_relative "boot"

require "rails"
# Pick the frameworks you want:
require "active_model/railtie"
require "active_job/railtie"
require "active_record/railtie"
# require "active_storage/engine"
require "action_controller/railtie"
require "action_mailer/railtie"
# require "action_mailbox/engine"
# require "action_text/engine"
require "action_view/railtie"
require "action_cable/engine"
# require "rails/test_unit/railtie"

# Require the gems listed in Gemfile, including any gems
# you've limited to :test, :development, or :production.
Bundler.require(*Rails.groups)

# Secrets come from OpenBao (AppRole) before anything else reads them -
# database.yml, secret_key_base, Active Record Encryption, the bank client.
require_relative "../lib/secure_boot/secrets"
SecureBoot::Secrets.load!
require_relative "../lib/secure_boot/db_tls"   # W8: DB_TLS=verify-full -> mTLS client cert from the vault PKI
require_relative "../lib/secure_boot/redis_url"   # W8 appsec: Redis ACL user + password from the vault (rr-01)

module Qasidpay
  class Application < Rails::Application
    # Initialize configuration defaults for originally generated Rails version.
    config.load_defaults 8.1

    # Please, add to the `ignore` list any other `lib` subdirectories that do
    # not contain `.rb` files, or that should not be reloaded or eager loaded.
    # Common ones are `templates`, `generators`, or `middleware`, for example.
    config.autoload_lib(ignore: %w[assets tasks secure_boot])

    # secret_key_base: from the vault in production. The migrator role gets a
    # throw-away value (migrations sign and encrypt nothing) and never sees the real one.
    unless ENV["SECRET_KEY_BASE_DUMMY"]
      skb = SecureBoot::Secrets["secret_key_base"] || ENV["SECRET_KEY_BASE"]
      skb ||= SecureRandom.hex(64) if SecureBoot::Secrets.role == "migrator"
      raise SecureBoot::Secrets::Missing, "secret_key_base not in vault" if skb.nil? && ENV["RAILS_ENV"] == "production"
      config.secret_key_base = skb if skb
    end

    config.time_zone = "Asia/Karachi"
    config.active_record.schema_format = :sql    # keep triggers/constraints in structure.sql
    config.active_job.queue_adapter = :solid_queue
    # Configuration for the application, engines, and railties goes here.
    #
    # These settings can be overridden in specific environments using the files
    # in config/environments, which are processed later.
    #
    # config.time_zone = "Central Time (US & Canada)"
    # config.eager_load_paths << Rails.root.join("extras")

    # Don't generate system test files.
    config.generators.system_tests = nil
  end
end
