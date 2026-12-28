source "https://rubygems.org"

# Bundle edge Rails instead: gem "rails", github: "rails/rails", branch: "main"
gem "rails", "~> 8.1.4", ">= 8.1.4.1"
# The modern asset pipeline for Rails [https://github.com/rails/propshaft]
gem "propshaft"
# Use postgresql as the database for Active Record
gem "pg", "~> 1.1"
# Use the Puma web server [https://github.com/puma/puma]
gem "puma", ">= 5.0"
# Use JavaScript with ESM import maps [https://github.com/rails/importmap-rails]
gem "importmap-rails"
# Hotwire's SPA-like page accelerator [https://turbo.hotwired.dev]
gem "turbo-rails"
# Hotwire's modest JavaScript framework [https://stimulus.hotwired.dev]
gem "stimulus-rails"

# Use Active Model has_secure_password [https://guides.rubyonrails.org/active_model_basics.html#securepassword]
gem "bcrypt", "~> 3.1.7"

# Windows does not include zoneinfo files, so bundle the tzinfo-data gem
gem "tzinfo-data", platforms: %i[ windows jruby ]

# Use the database-backed adapters for Rails.cache, Active Job, and Action Cable
gem "solid_cache"
gem "solid_queue"
gem "solid_cable"

# Reduces boot times through caching; required in config/boot.rb
gem "bootsnap", require: false

group :development, :test do
  # See https://guides.rubyonrails.org/debugging_rails_applications.html#debugging-with-the-debug-gem
  gem "debug", platforms: %i[ mri windows ], require: "debug/prelude"

  # Audits gems for known security defects (use config/bundler-audit.yml to ignore issues)
  gem "bundler-audit", require: false

  # Static analysis for security vulnerabilities [https://brakemanscanner.org/]
  gem "brakeman", require: false

  # Omakase Ruby styling [https://github.com/rails/rubocop-rails-omakase/]
  gem "rubocop-rails-omakase", require: false
end

group :development do
  # Use console on exceptions pages [https://github.com/rails/web-console]
  gem "web-console"
end

# --- QasidPay additions ---
gem "rotp", "~> 6.3"          # TOTP two-factor codes
gem "rqrcode", "~> 3.0"       # QR for 2FA setup + payment QR
gem "rack-attack", "~> 6.7"   # throttling / abuse protection
gem "redis", "~> 6.1"         # shared counters for rack-attack
gem "csv", "~> 3.3"          # Ruby 3.4+ no longer ships csv as a default gem
gem "webauthn", "~> 3.5"     # passkeys (W3C WebAuthn L3) - W1 security
# --- W3 performance ---
gem "vernier", "~> 1.8", require: false   # GVL-aware sampling profiler: flame graphs of the hot path (script/perf/profile_transfer.rb)
# --- W6 platform ---
gem "pundit", "~> 2.5"                                   # authorization policies (app/policies), verify_authorized
gem "opentelemetry-sdk", "~> 1.8"                        # distributed tracing (config/initializers/opentelemetry.rb)
gem "opentelemetry-exporter-otlp", "~> 0.30"
gem "opentelemetry-instrumentation-rack", "~> 0.26"
gem "opentelemetry-instrumentation-rails", "~> 0.36"
gem "opentelemetry-instrumentation-active_record", "~> 0.9"
gem "opentelemetry-instrumentation-pg", "~> 0.30"
gem "opentelemetry-instrumentation-net_http", "~> 0.23"
gem "opentelemetry-instrumentation-active_job", "~> 0.8"
group :development, :test do
  gem "kamal", "~> 2.7", require: false                  # deploy config (config/deploy.yml), validated with `kamal config` (not in the runtime image)
end
