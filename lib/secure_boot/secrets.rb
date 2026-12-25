require_relative "vault"

module SecureBoot
  # Where every secret the app uses comes from. Loaded once, very early
  # (config/application.rb), before database.yml or any initializer runs.
  #
  #   production : OpenBao KV v2, via AppRole (file mounted by Docker at /run/secrets).
  #                Missing vault = refuse to boot. Nothing secret in ENV or the image.
  #   test / dev : the same, if an AppRole file is mounted (the ci container has
  #                its own narrow role); otherwise fixed, obviously-fake dev values.
  #
  # Values live in this module's memory only (not copied into ENV, so child
  # processes and crash dumps of ENV don't carry them).
  module Secrets
    class Missing < StandardError; end

    # Which identity this process runs as. Each role has its own vault policy and
    # sees only its own path:  app -> secret/qasidpay/app, migrator ->
    # secret/qasidpay/db-migrator, banksim -> secret/banksim, ci -> secret/qasidpay/ci
    ROLE_PATHS = {
      "app" => "qasidpay/app", "migrator" => "qasidpay/db-migrator",
      "banksim" => "banksim", "ci" => "qasidpay/ci"
    }.freeze

    module_function

    def role = ENV.fetch("QASIDPAY_ROLE", "app")
    def vault = @vault
    def source = @source

    def load!
      return if @loaded
      @values = {}
      file = ENV["VAULT_APPROLE_FILE"]
      if file && File.readable?(file) && ENV["VAULT_ADDR"].to_s != ""
        @vault = Vault.from_file(ENV.fetch("VAULT_ADDR"), file)
        path = ROLE_PATHS.fetch(role) { raise Missing, "unknown QASIDPAY_ROLE #{role}" }
        @values = with_boot_retries { @vault.kv(path) }
        @source = :vault
      else
        @source = :fallback
      end
      @loaded = true
    end

    # fetch("secret_key_base", dev: "...")  -> value | dev fallback (local/test/build only) | raise
    def fetch(name, dev: nil)
      load!
      v = @values[name.to_s]
      return v if v && v != ""
      return dev if dev && fallback_allowed?
      raise Missing, "secret #{name} not available for role #{role} (source: #{@source})"
    end

    def [](name) = (load!; v = @values[name.to_s]; v unless v.nil? || v == "")

    def fallback_allowed?
      env = ENV.fetch("RAILS_ENV", "development")
      %w[development test].include?(env) || ENV["SECRET_KEY_BASE_DUMMY"].to_s != "" || @source == :fallback && role == "banksim"
    end

    # The vault may still be starting (compose brings it up in parallel).
    def with_boot_retries(tries: 15)
      n = 0
      begin
        yield
      rescue Vault::Error => e
        n += 1
        raise if n >= tries || e.is_a?(Vault::Forbidden)
        sleep 1
        retry
      end
    end

    def reset! = (@loaded = false; @values = {}; @vault = nil)   # tests only
  end
end
