# W12: QP-SIG-1 request signatures (mobile/docs/PROTOCOL.md §2) - proof of possession of the
# device's hardware key on every call. Same canonical string as mobile/src/security/canonical.ts.
# Ideas from DPoP (RFC 9449: ath, jti, iat) and HTTP Message Signatures (RFC 9421: method, path,
# content digest). ECDSA P-256 / SHA-256, DER signature, base64url without padding.
module Mobile
  module Signature
    VERSION = "QP-SIG-1"
    PRESENCE = "QP-PRESENCE-1"
    ENROLL = "QP-ENROLL-1"
    WINDOW = 60          # seconds of clock skew we accept
    NONCE_TTL = 5.minutes # > 2 x WINDOW: a nonce cannot be replayed while its timestamp is valid
    NONCE_RE = /\A[A-Za-z0-9_-]{22,64}\z/
    P256_SPKI_PREFIX = ["3059301306072a8648ce3d020106082a8648ce3d030107034200"].pack("H*").freeze
    Invalid = Class.new(StandardError)

    module_function

    def sha256_hex(data) = OpenSSL::Digest::SHA256.hexdigest(data.to_s.b)

    def canonical(method:, path:, body:, timestamp:, nonce:, device_id:, access_token:, version: VERSION)
      [version, method.to_s.upcase, path.to_s, sha256_hex(body), timestamp.to_s, nonce.to_s, device_id.to_s,
       access_token.present? ? sha256_hex(access_token) : "-"].join("\n")
    end

    def enrollment_payload(challenge, public_key_b64) = [ENROLL, challenge, sha256_hex(public_key_b64)].join("\n")

    # Parses a base64 SPKI and insists on an EC P-256 key (no RSA, no other curves).
    def public_key(spki_b64)
      der = Base64.strict_decode64(spki_b64.to_s)
      raise Invalid, "public key must be a 91-byte P-256 SubjectPublicKeyInfo" unless der.bytesize == 91 && der.start_with?(P256_SPKI_PREFIX)
      key = OpenSSL::PKey.read(der)
      raise Invalid, "not a P-256 key" unless key.is_a?(OpenSSL::PKey::EC) && key.group.curve_name == "prime256v1"
      key
    rescue ArgumentError, OpenSSL::PKey::PKeyError => e
      raise Invalid, "bad public key (#{e.class.name.demodulize})"
    end

    def decode_b64url(s, max: 200)
      s = s.to_s
      raise Invalid, "not base64url" unless s.length.between?(16, max) && s.match?(/\A[A-Za-z0-9_-]+\z/)
      Base64.urlsafe_decode64(s + "=" * ((4 - s.length % 4) % 4))
    end

    # true/false - never raises on attacker input.
    def valid?(spki_b64, signature_b64url, data)
      return false if signature_b64url.blank?
      public_key(spki_b64).verify("SHA256", decode_b64url(signature_b64url), data.to_s.b)
    rescue Invalid, OpenSSL::PKey::PKeyError, ArgumentError
      false
    end

    # Replay cache: the PRIMARY KEY (device, nonce) makes "first time seen?" one atomic INSERT.
    def fresh_nonce?(device_id, nonce)
      sql = ActiveRecord::Base.sanitize_sql_array(
        ["INSERT INTO mobile_nonces (mobile_device_id, nonce, created_at) VALUES (?, ?, now()) ON CONFLICT DO NOTHING RETURNING 1", device_id.to_i, nonce.to_s])
      ActiveRecord::Base.uncached { ActiveRecord::Base.connection.select_value(sql, "mobile_nonce") }.present?
    end

    def purge_nonces!(older_than: NONCE_TTL.ago)
      total = 0
      loop do
        n = ActiveRecord::Base.connection.exec_delete(ActiveRecord::Base.sanitize_sql_array(
          ["DELETE FROM mobile_nonces WHERE ctid IN (SELECT ctid FROM mobile_nonces WHERE created_at < ? LIMIT 10000)", older_than]), "mobile_nonce_purge")
        total += n
        break if n < 10_000
      end
      total
    end
  end
end
