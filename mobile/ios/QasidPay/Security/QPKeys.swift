import Foundation
import Security
import LocalAuthentication

/// Hardware-backed signing keys (PROTOCOL.md §1).
///  * qp_device_v1   - Secure Enclave P-256, no user auth: signs every request (QP-Signature)
///  * qp_presence_v1 - Secure Enclave P-256, .biometryCurrentSet: every signature needs Face ID / Touch ID
///                     and the key dies when the enrolled biometrics change (re-enrolment = new device)
/// The private keys never leave the Secure Enclave; only SPKI public keys and DER signatures come out.
enum QPKeys {
  static let deviceAlias = "qp_device_v1"
  static let presenceAlias = "qp_presence_v1"

  /// Fixed DER prefix of a P-256 SubjectPublicKeyInfo (algorithm id-ecPublicKey + prime256v1, BIT STRING of 66 bytes).
  static let p256SpkiHeader: [UInt8] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
  ]

  private static func tag(_ alias: String) -> Data { Data("app.qasidpay.sandbox.\(alias)".utf8) }

  // MARK: lookup

  static func privateKey(_ alias: String, context: LAContext? = nil) -> SecKey? {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag(alias),
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
    ]
    if let context { query[kSecUseAuthenticationContext as String] = context }
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let item else { return nil }
    return (item as! SecKey) // swiftlint:disable:this force_cast - CF type, cannot fail for kSecClassKey
  }

  static func exists(_ alias: String) -> Bool {
    // A key-ref lookup never triggers biometrics (only signing does).
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    return privateKey(alias, context: ctx) != nil
  }

  static var secureEnclaveAvailable: Bool {
    #if targetEnvironment(simulator)
      return false
    #else
      return true
    #endif
  }

  // MARK: generate

  /// Generates a fresh key (old one with the same alias is removed first). Falls back to a software
  /// keychain key only where the Secure Enclave does not exist (simulator) - reported as "software".
  @discardableResult
  static func generate(_ alias: String, requirePresence: Bool) throws -> (SecKey, String) {
    delete(alias)
    let protection: CFString = requirePresence ? kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    var flags: SecAccessControlCreateFlags = []
    if secureEnclaveAvailable { flags.insert(.privateKeyUsage) }
    if requirePresence { flags.insert(.biometryCurrentSet) }

    var cfError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(kCFAllocatorDefault, protection, flags, &cfError) else {
      throw QPError.fromSecurity(cfError?.takeRetainedValue(), fallback: "keygen_failed")
    }
    var attrs: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tag(alias),
        kSecAttrLabel as String: alias,
        kSecAttrAccessControl as String: access,
      ] as [String: Any],
    ]
    if secureEnclaveAvailable { attrs[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave }

    guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &cfError) else {
      throw QPError.fromSecurity(cfError?.takeRetainedValue(), fallback: "keygen_failed")
    }
    return (key, secureEnclaveAvailable ? "secure_enclave" : "software")
  }

  static func delete(_ alias: String) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag(alias),
    ]
    SecItemDelete(query as CFDictionary)
  }

  // MARK: public key / signing

  /// base64 (standard, padded) SPKI DER of the key's public half.
  static func spkiBase64(_ privateKey: SecKey) throws -> String {
    guard let pub = SecKeyCopyPublicKey(privateKey) else { throw QPError.make("key_missing", "no public key") }
    var cfError: Unmanaged<CFError>?
    guard let raw = SecKeyCopyExternalRepresentation(pub, &cfError) as Data? else {
      throw QPError.fromSecurity(cfError?.takeRetainedValue(), fallback: "key_export_failed")
    }
    guard raw.count == 65, raw.first == 0x04 else { throw QPError.make("key_export_failed", "unexpected EC point length \(raw.count)") }
    return (Data(p256SpkiHeader) + raw).base64EncodedString()
  }

  /// ECDSA P-256 / SHA-256 over the UTF-8 payload; DER signature, base64url without padding.
  /// For the presence key the LAContext carries the prompt text and the Secure Enclave asks for
  /// biometrics itself (CryptoKit-free, so it works on iOS 15).
  static func sign(alias: String, payload: String, context: LAContext? = nil) throws -> String {
    guard let key = privateKey(alias, context: context) else { throw QPError.make("key_missing", "\(alias) does not exist; enrol again") }
    var cfError: Unmanaged<CFError>?
    guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, Data(payload.utf8) as CFData, &cfError) as Data? else {
      throw QPError.fromSecurity(cfError?.takeRetainedValue(), fallback: "sign_failed")
    }
    return QPBase64.url(sig)
  }
}
