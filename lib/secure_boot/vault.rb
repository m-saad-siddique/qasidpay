require "net/http"
require "json"
require "base64"

module SecureBoot
  # Minimal OpenBao/Vault HTTP client (no gem: fewer dependencies in the trust path).
  #
  # Auth: AppRole. role_id + secret_id come from a file Docker mounts at
  # /run/secrets/vault_approle (never in the image, never in env). The token we get
  # back is short-lived (1 h, bound to the Docker network CIDR); we log in again
  # when it is close to expiry, so a leaked token is worthless soon after.
  class Vault
    class Error < StandardError; end
    class Forbidden < Error; end

    OPEN_TIMEOUT = 2
    READ_TIMEOUT = 5

    attr_reader :addr

    def initialize(addr:, role_id:, secret_id:)
      @addr = URI(addr)
      @role_id = role_id
      @secret_id = secret_id
      @mutex = Mutex.new
      @token = nil
      @token_expires_at = Time.at(0)
    end

    def self.from_file(addr, path)
      creds = JSON.parse(File.read(path))
      new(addr:, role_id: creds.fetch("role_id"), secret_id: creds.fetch("secret_id"))
    end

    # KV v2: secret/data/<path> -> the latest version's key/value hash
    def kv(path) = request(:get, "/v1/secret/data/#{path}").dig("data", "data") || {}

    # ---- Transit (encryption as a service; keys never leave the vault) ----
    # A fresh 256-bit data key: plaintext for local use right now + the same key
    # wrapped (encrypted) by the transit key, which is what we store.
    def datakey(key)
      d = request(:post, "/v1/transit/datakey/plaintext/#{key}", { bits: 256 }).fetch("data")
      [Base64.strict_decode64(d.fetch("plaintext")), d.fetch("ciphertext")]
    end

    def decrypt(key, ciphertext)
      Base64.strict_decode64(request(:post, "/v1/transit/decrypt/#{key}", { ciphertext: }).dig("data", "plaintext"))
    end

    # Re-encrypt a wrapped key under the newest transit key version (the vault
    # never reveals the plaintext to us during a rewrap).
    def rewrap(key, ciphertext) = request(:post, "/v1/transit/rewrap/#{key}", { ciphertext: }).dig("data", "ciphertext")

    def hmac(key, input)
      request(:post, "/v1/transit/hmac/#{key}/sha2-256", { input: Base64.strict_encode64(input) }).dig("data", "hmac")
    end

    def token
      @mutex.synchronize do
        login! if @token.nil? || Time.now > @token_expires_at - 60
        @token
      end
    end

    def request(method, path, body = nil, retried: false)
      attempts = 0
      begin
        attempts += 1
        res = http(method, path, body, path.start_with?("/v1/auth/") ? nil : token)
      rescue Timeout::Error, SystemCallError, IOError, SocketError, OpenSSL::SSL::SSLError => e
        retry if attempts < 4 && sleep(0.25 * attempts)
        raise Error, "vault unreachable (#{e.class})"
      end
      case res.code.to_i
      when 200..299 then res.body.to_s.empty? ? {} : JSON.parse(res.body)
      when 403
        # token revoked/expired early -> log in again once, then give up
        raise Forbidden, "vault denied #{method.upcase} #{path}" if retried || path.start_with?("/v1/auth/")
        @mutex.synchronize { @token = nil }
        request(method, path, body, retried: true)
      when 503 then raise Error, "vault sealed or unavailable"
      else
        errs = (JSON.parse(res.body)["errors"] rescue nil)
        raise Error, "vault #{res.code} on #{path}: #{Array(errs).join('; ')[0, 200]}"
      end
    end

    private

    def login!
      res = http(:post, "/v1/auth/approle/login", { role_id: @role_id, secret_id: @secret_id }, nil)
      raise Forbidden, "vault AppRole login refused (#{res.code})" unless res.code.to_i == 200
      auth = JSON.parse(res.body).fetch("auth")
      @token = auth.fetch("client_token")
      @token_expires_at = Time.now + auth.fetch("lease_duration").to_i
    end

    def http(method, path, body, token)
      req = (method == :get ? Net::HTTP::Get : Net::HTTP::Post).new(path, "Content-Type" => "application/json")
      req["X-Vault-Token"] = token if token
      req.body = JSON.generate(body) if body
      Net::HTTP.start(@addr.host, @addr.port, use_ssl: @addr.scheme == "https",
                      open_timeout: OPEN_TIMEOUT, read_timeout: READ_TIMEOUT) { |h| h.request(req) }
    end
  end
end
