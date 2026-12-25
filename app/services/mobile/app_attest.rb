# W12: Apple App Attest attestation verification (developer.apple.com/documentation/devicecheck/
# validating-apps-that-connect-to-your-server). The app calls DCAppAttestService.attestKey(keyId,
# clientDataHash) where clientDataHash = SHA-256(UTF-8 of the hex requestHash) (PROTOCOL §9). Tokens arrive
# as "attestation.<b64url CBOR>" (first time) or "assertion.<b64url CBOR>" (later, signed by the attested key).
#   1. x5c = [credCert, intermediate] chains to Apple's App Attestation Root CA (config/mobile/)
#   2. nonce = SHA-256(authData || clientDataHash) equals extension 1.2.840.113635.100.8.2 of credCert
#   3. keyId = SHA-256 of credCert's public key point
#   4. authData: rpIdHash = SHA-256("<TEAMID>.<bundle id>"), counter 0, aaguid appattest/appattestdevelop,
#      credentialId = keyId
module Mobile
  module AppAttest
    NONCE_OID = "1.2.840.113635.100.8.2"
    AAGUID = { "appattestdevelop".b => "development", "appattest".b + ("\x00".b * 7) => "production" }.freeze
    Result = Data.define(:ok, :reason, :environment, :counter, :key_id, :public_key)

    module_function

    def client_data_hash(request_hash_hex) = OpenSSL::Digest::SHA256.digest(request_hash_hex.to_s)

    # "attestation.<b64url>" / "assertion.<b64url>" / bare base64 (attestation) -> [kind, CBOR bytes]
    def split_token(token)
      kind, data = token.to_s.split(".", 2)
      return ["attestation", Base64.decode64(token.to_s)] unless data && %w[attestation assertion].include?(kind)
      [kind, Base64.urlsafe_decode64(data + "=" * ((4 - data.length % 4) % 4))]
    end

    # Later requests: CBOR {signature, authenticatorData}; nonce = SHA-256(authenticatorData || clientDataHash)
    # signed by the attested key; rpIdHash ours; counter strictly greater than the stored one (replay).
    def verify_assertion(cbor, public_key_b64:, counter:, client_data_hash:, expected_app_id: app_id)
      obj = CBOR.decode(cbor)
      auth, sig = obj["authenticatorData"].to_s.b, obj["signature"].to_s.b
      key = OpenSSL::PKey.read(Base64.strict_decode64(public_key_b64.to_s))
      nonce = OpenSSL::Digest::SHA256.digest(auth + client_data_hash.b)
      return fail_result("assertion signature invalid") unless key.verify("SHA256", sig, nonce)
      rp_hash, _flags, new_counter = auth.unpack("a32 C N")
      return fail_result("rpIdHash is not our app") unless rp_hash == OpenSSL::Digest::SHA256.digest(expected_app_id)
      return fail_result("assertion counter did not increase (replay)") unless new_counter > counter.to_i
      Result.new(ok: true, reason: nil, environment: nil, counter: new_counter, key_id: nil, public_key: public_key_b64)
    rescue CBOR::MalformedFormatError, EOFError, OpenSSL::PKey::PKeyError, ArgumentError, TypeError, NoMethodError => e
      fail_result("unparseable assertion (#{e.class.name.demodulize})")
    end


    def root = @root ||= OpenSSL::X509::Certificate.new(File.read(Rails.root.join("config/mobile/apple_app_attest_root.pem")).sub(/\A#.*\n/, ""))
    def app_id = ENV.fetch("MOBILE_IOS_APP_ID", "QASIDTEAM1.app.qasidpay.sandbox")   # <Team ID>.<bundle id>

    def verify(attestation_b64, key_id_b64:, client_data_hash:, trusted_root: root, expected_app_id: app_id)
      kind, raw = split_token(attestation_b64)
      return fail_result("expected an attestation") unless kind == "attestation"
      obj = CBOR.decode(raw)
      return fail_result("format is not apple-appattest") unless obj["fmt"] == "apple-appattest"
      x5c = Array(obj.dig("attStmt", "x5c")).map { OpenSSL::X509::Certificate.new(_1) }
      return fail_result("x5c must hold credCert + intermediate") unless x5c.size >= 2
      cred, inter = x5c[0], x5c[1]
      return fail_result("certificate chain does not reach the App Attest root") unless cred.verify(inter.public_key) && inter.verify(trusted_root.public_key)
      now = Time.current
      return fail_result("certificate expired") unless [cred, inter].all? { _1.not_before <= now && now <= _1.not_after }

      auth = obj["authData"].to_s.b
      nonce = OpenSSL::Digest::SHA256.digest(auth + client_data_hash.b)
      ext = cred.extensions.find { _1.oid == NONCE_OID } or return fail_result("nonce extension missing")
      seq = OpenSSL::ASN1.decode(ext.value_der)
      got = seq.value.first.value.first.value
      return fail_result("nonce mismatch (replayed or for another request)") unless ActiveSupport::SecurityUtils.secure_compare(got.to_s.b, nonce)

      point = cred.public_key.public_key.to_octet_string(:uncompressed)
      key_id = Base64.decode64(key_id_b64.to_s.tr("-_", "+/"))
      return fail_result("keyId is not the attested key") unless OpenSSL::Digest::SHA256.digest(point) == key_id

      rp_hash, _flags, counter, aaguid = auth.unpack("a32 C N a16")
      return fail_result("rpIdHash is not our app") unless rp_hash == OpenSSL::Digest::SHA256.digest(expected_app_id)
      return fail_result("counter must be 0 at attestation") unless counter.zero?
      env = AAGUID[aaguid] or return fail_result("unknown aaguid")
      cred_len = auth.byteslice(53, 2).unpack1("n")
      return fail_result("credentialId is not the key id") unless auth.byteslice(55, cred_len) == key_id
      Result.new(ok: true, reason: nil, environment: env, counter:, key_id: key_id_b64, public_key: Base64.strict_encode64(cred.public_key.public_to_der))
    rescue CBOR::MalformedFormatError, EOFError, OpenSSL::X509::CertificateError, OpenSSL::ASN1::ASN1Error, ArgumentError, TypeError, NoMethodError => e
      fail_result("unparseable attestation (#{e.class.name.demodulize})")
    end

    def fail_result(reason) = Result.new(ok: false, reason:, environment: nil, counter: nil, key_id: nil, public_key: nil)
  end
end
