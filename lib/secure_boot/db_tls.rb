require "fileutils"
require "openssl"

module SecureBoot
  # W8 layers: mutual TLS to the database (docs/upgrade/W8-parts/layers-egress-mtls.md).
  #
  # With DB_TLS=verify-full every process asks OpenBao's PKI engine (internal CA whose key
  # never leaves the vault) for its OWN short-lived client certificate at boot:
  #   pki/issue/pg-client-<role>   CN = the role's DB user (qasidpay_app, qasidpay_migrator, qasidpay_ci)
  # The key, cert and the issuing CA are written to a per-process tmpfs dir (0600, never the
  # image or a volume). libpq then connects with sslmode=verify-full: the server (db or
  # pgbouncer) must present a cert from the same CA for exactly that host name, and the server
  # requires our client cert (pg_hba hostssl ... clientcert=verify-ca / pgbouncer
  # client_tls_sslmode=verify-full). A renewal thread re-issues at 2/3 of the lifetime; libpq
  # reads the files on every new connection, so renewal needs no restart.
  module DbTls
    TTL_HOURS = Integer(ENV.fetch("DB_TLS_CERT_TTL_HOURS", "720"))   # 30 days
    ROLE_CN = { "app" => "qasidpay_app", "migrator" => "qasidpay_migrator", "ci" => "qasidpay_ci" }.freeze

    module_function

    def enabled? = ENV["DB_TLS"].to_s == "verify-full"

    # -> { sslmode:, sslrootcert:, sslcert:, sslkey: } or nil (TLS off / no vault)
    def params
      return nil unless enabled?
      return @params if @params && @pid == Process.pid
      vault = SecureBoot::Secrets.vault or raise SecureBoot::Secrets::Missing, "DB_TLS=verify-full needs the vault (PKI)"
      role = SecureBoot::Secrets.role
      cn = ROLE_CN.fetch(role) { raise SecureBoot::Secrets::Missing, "no DB client certificate role for #{role}" }
      @pid = Process.pid
      @dir = File.join(ENV.fetch("DB_TLS_DIR", "/tmp"), "pgtls-#{role}-#{Process.pid}")
      issue!(vault, role, cn)
      start_renewal(vault, role, cn)
      @params = { sslmode: "verify-full", sslrootcert: path("ca.crt"), sslcert: path("client.crt"), sslkey: path("client.key") }
    end

    def path(f) = File.join(@dir, f)

    def issue!(vault, role, cn)
      d = SecureBoot::Secrets.with_boot_retries do
        vault.request(:post, "/v1/pki/issue/pg-client-#{role}", { common_name: cn, ttl: "#{TTL_HOURS}h" }).fetch("data")
      end
      FileUtils.mkdir_p(@dir, mode: 0o700)
      write("client.key", d.fetch("private_key"))
      write("client.crt", d.fetch("certificate"))
      chain = Array(d["ca_chain"])
      write("ca.crt", chain.empty? ? d.fetch("issuing_ca") : chain.join("\n"))
      @expires_at = Time.at(Integer(d.fetch("expiration")))
    end

    # write-then-rename: a connection opening mid-renewal never reads half a key
    def write(name, pem)
      tmp = path("#{name}.tmp")
      File.open(tmp, File::WRONLY | File::CREAT | File::TRUNC, 0o600) { _1.write(pem.end_with?("\n") ? pem : "#{pem}\n") }
      File.rename(tmp, path(name))
    end

    def start_renewal(vault, role, cn)
      Thread.new do
        Thread.current.name = "db-tls-renew"
        loop do
          sleep [(@expires_at - Time.now) * 2 / 3, 60].max
          begin
            issue!(vault, role, cn)
          rescue StandardError => e
            warn "[db-tls] renewal failed (#{e.class}); retrying in 5 min"
            sleep 300
          end
        end
      end
    end

    def expires_at = @expires_at
    def reset! = (@params = nil; @pid = nil)   # tests only
  end
end
