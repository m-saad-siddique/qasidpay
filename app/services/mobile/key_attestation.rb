# W12: Android hardware key attestation (developer.android.com/privacy-and-security/security-key-attestation).
# The app generates its key with our challenge; the Keystore returns a certificate chain whose leaf
# carries the KeyDescription extension (OID 1.3.6.1.4.1.11129.2.1.17). We verify:
#   * every certificate is signed by the next one, and the last one is a Google attestation root
#     (config/mobile/google_attestation_roots.pem, from android.googleapis.com/attestation/root);
#   * the leaf's public key IS the key the app enrolled; the challenge is ours (no replayed chain);
#   * attestationSecurityLevel (TEE=1 / StrongBox=2), purpose SIGN, origin GENERATED, the app id
#     (package + signing cert digest) and rootOfTrust (verified boot + locked bootloader).
# A chain that ends anywhere else (emulator, software keystore, our own test CA) => "software".
module Mobile
  module KeyAttestation
    OID = "1.3.6.1.4.1.11129.2.1.17"
    LEVELS = { 0 => "software", 1 => "tee", 2 => "strongbox" }.freeze
    BOOT = { 0 => "verified", 1 => "self_signed", 2 => "unverified", 3 => "failed" }.freeze
    PURPOSE_SIGN = 2
    ORIGIN_GENERATED = 0
    Result = Data.define(:ok, :reason, :security_level, :google_root, :boot_state, :device_locked, :package, :details)

    module_function

    def roots
      @roots ||= File.read(Rails.root.join("config/mobile/google_attestation_roots.pem")).scan(/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/m).filter_map do |pem|
        OpenSSL::X509::Certificate.new(pem).public_key.public_to_der
      rescue OpenSSL::X509::CertificateError, OpenSSL::PKey::PKeyError
        nil   # e.g. the ML-DSA root on an OpenSSL without PQC support
      end
    end

    # chain_b64: leaf first. trusted_roots: injectable for tests (DER public keys).
    def verify(chain_b64, challenge:, public_key_b64:, package: nil, trusted_roots: roots)
      certs = Array(chain_b64).first(10).map { OpenSSL::X509::Certificate.new(Base64.strict_decode64(_1.to_s)) }
      return fail_result("empty chain") if certs.empty?
      certs.each_cons(2) { |c, issuer| return fail_result("chain signature broken") unless c.verify(issuer.public_key) }
      root = certs.last
      google = trusted_roots.include?(root.public_key.public_to_der) && root.verify(root.public_key)
      leaf = certs.first
      return fail_result("attested key is not the enrolled key") unless leaf.public_key.public_to_der == Base64.strict_decode64(public_key_b64.to_s)
      ext = leaf.extensions.find { _1.oid == OID } or return fail_result("no KeyDescription extension")
      desc = parse(ext.value_der)
      return fail_result("attestation challenge mismatch") unless challenge_matches?(desc[:challenge].to_s.b, challenge.to_s)
      hw = desc[:hardware]
      auth = hw[:purpose] ? hw : desc[:software]
      return fail_result("key purpose is not SIGN") unless Array(auth[:purpose]).include?(PURPOSE_SIGN)
      origin = hw[:origin] || desc[:software][:origin]
      return fail_result("key was imported, not generated in the keystore") if origin && origin != ORIGIN_GENERATED
      app_id = desc[:software][:app_id] || hw[:app_id] || {}
      return fail_result("attested for another app (#{app_id[:package]})") if package && app_id[:package] && app_id[:package] != package
      level = google ? LEVELS.fetch(desc[:attestation_level], "software") : "software"
      rot = hw[:root_of_trust] || {}
      Result.new(ok: true, reason: nil, security_level: level, google_root: google, boot_state: rot[:boot_state], device_locked: rot[:device_locked],
                 package: app_id[:package], details: { attestation_version: desc[:version], keymint_level: LEVELS[desc[:keymint_level]],
                                                       signature_digests: app_id[:digests], google_root: google, boot_state: rot[:boot_state],
                                                       device_locked: rot[:device_locked], os_patch: hw[:os_patch] })
    rescue OpenSSL::X509::CertificateError, OpenSSL::ASN1::ASN1Error, ArgumentError, TypeError, NoMethodError => e
      fail_result("unparseable attestation (#{e.class.name.demodulize})")
    end

    # The app passes the base64url-decoded challenge (32 bytes) to setAttestationChallenge; the UTF-8
    # text of the challenge is accepted too.
    def challenge_matches?(got, challenge)
      decoded = (Base64.urlsafe_decode64(challenge + "=" * ((4 - challenge.length % 4) % 4)) rescue "")
      [decoded.b, challenge.b].any? { _1.bytesize == got.bytesize && ActiveSupport::SecurityUtils.secure_compare(_1, got) }
    end

    def fail_result(reason) = Result.new(ok: false, reason:, security_level: "software", google_root: false, boot_state: nil, device_locked: nil, package: nil, details: { reason: })

    # KeyDescription ::= SEQUENCE { attestationVersion, attestationSecurityLevel, keyMintVersion,
    #   keyMintSecurityLevel, attestationChallenge, uniqueId, softwareEnforced, hardwareEnforced }
    def parse(der)
      seq = OpenSSL::ASN1.decode(der).value
      { version: seq[0].value.to_i, attestation_level: seq[1].value.to_i, keymint_level: seq[3].value.to_i,
        challenge: seq[4].value, software: auth_list(seq[6]), hardware: auth_list(seq[7]) }
    end

    # AuthorizationList: SEQUENCE of [tag] EXPLICIT fields. We read the ones that matter.
    def auth_list(node)
      out = {}
      Array(node.value).each do |f|
        inner = f.value.is_a?(Array) ? f.value.first : f
        case f.tag
        when 1 then out[:purpose] = Array(inner.value).map { _1.value.to_i }
        when 702 then out[:origin] = inner.value.to_i
        when 704
          v = inner.value
          out[:root_of_trust] = { device_locked: v[1].value == true, boot_state: BOOT[v[2].value.to_i] }
        when 706 then out[:os_patch] = inner.value.to_i
        when 709
          app = OpenSSL::ASN1.decode(inner.value).value
          pkgs = Array(app[0].value).map { _1.value[0].value }
          digests = Array(app[1]&.value).map { _1.value.unpack1("H*") }
          out[:app_id] = { package: pkgs.first, digests: }
        end
      end
      out
    end
  end
end
