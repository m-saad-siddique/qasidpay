require "uri"

module SecureBoot
  # W8 appsec (rr-01, docs/upgrade/W8-parts/appsec.md): Redis used to accept ANY client on the
  # internal network without a password. From there an attacker could DEL the Rack::Attack
  # counters (reset login/API throttles at will), delete BotGuard blocks (`bots:block:<ip>`),
  # pre-claim single-use nonces, or write blocks for other people's IPs (DoS).
  # Now Redis runs with an ACL file (written by `bin/vault-init redis`): the default user is
  # off and every process authenticates as its own ACL user with a password from the vault
  # (secret/qasidpay/app -> user "app", secret/qasidpay/ci -> user "ci", keys bots-test:* only).
  #
  #   SecureBoot::RedisUrl.call            -> "redis://app:<pw>@redis:6379/0"
  #   SecureBoot::RedisUrl.call(db: 15)    -> same server, db 15
  # Without a password in the vault (local dev without OpenBao) the plain REDIS_URL is used.
  module RedisUrl
    module_function

    def user = Secrets.role == "ci" ? "ci" : "app"

    def call(db: nil, base: ENV["REDIS_URL"].presence || "redis://redis:6379/0")
      uri = URI(base)
      pw = Secrets["redis_password"]
      if pw
        uri.user = URI.encode_www_form_component(user)
        uri.password = URI.encode_www_form_component(pw)
      end
      uri.path = "/#{db}" if db
      uri.to_s
    end
  end
end
