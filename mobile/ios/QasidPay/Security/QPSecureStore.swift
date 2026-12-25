import Foundation
import Security
import LocalAuthentication

/// Keychain-only secure storage (PROTOCOL.md §1: qp_unlock_v1 / qp_store_v1 on iOS).
///  * requireAuth = true  -> item protected by .biometryCurrentSet, accessible only when a passcode is set,
///                           this device only: reading it shows Face ID / Touch ID, and the Secure Enclave
///                           releases the item only after a successful match (cryptographic unlock, not a bool).
///  * requireAuth = false -> AfterFirstUnlockThisDeviceOnly.
/// Never synchronised to iCloud Keychain, never in backups that restore to another device, never UserDefaults.
enum QPSecureStore {
  static let service = "app.qasidpay.sandbox.store"
  static let authService = "app.qasidpay.sandbox.store.auth"

  private static func base(_ key: String, auth: Bool) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: auth ? authService : service,
      kSecAttrAccount as String: key,
      kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
    ]
  }

  static func set(_ key: String, value: String, requireAuth: Bool) throws {
    // Remove from both classes so a key never exists twice with different protection.
    delete(key)
    var item = base(key, auth: requireAuth)
    item[kSecValueData as String] = Data(value.utf8)
    if requireAuth {
      var cfError: Unmanaged<CFError>?
      guard let access = SecAccessControlCreateWithFlags(kCFAllocatorDefault, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                         .biometryCurrentSet, &cfError) else {
        throw QPError.fromSecurity(cfError?.takeRetainedValue(), fallback: "store_failed")
      }
      item[kSecAttrAccessControl as String] = access
    } else {
      item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    }
    let status = SecItemAdd(item as CFDictionary, nil)
    guard status == errSecSuccess else {
      throw QPError.make(status == errSecAuthFailed ? "no_passcode" : "store_failed", "keychain add failed (\(status))")
    }
  }

  /// nil when the item does not exist. Must not run on the main thread when requireAuth (blocks for the prompt).
  static func get(_ key: String, requireAuth: Bool, prompt: String) throws -> String? {
    var query = base(key, auth: requireAuth)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    if requireAuth {
      let ctx = LAContext()
      ctx.localizedReason = prompt
      ctx.localizedFallbackTitle = "" // biometrics only: the passcode fallback would weaken the factor
      query[kSecUseAuthenticationContext as String] = ctx
    }
    var out: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &out)
    switch status {
    case errSecSuccess:
      guard let data = out as? Data else { return nil }
      return String(data: data, encoding: .utf8)
    case errSecItemNotFound:
      return nil
    case errSecUserCanceled:
      throw QPError.make("presence_cancelled", "user cancelled the biometric prompt")
    case errSecAuthFailed:
      throw QPError.make("presence_failed", "biometric match failed")
    default:
      throw QPError.make("store_failed", "keychain read failed (\(status))")
    }
  }

  static func delete(_ key: String) {
    SecItemDelete(base(key, auth: false) as CFDictionary)
    SecItemDelete(base(key, auth: true) as CFDictionary)
  }

  static func wipe() {
    for svc in [service, authService] {
      let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: svc]
      SecItemDelete(q as CFDictionary)
    }
  }

  static func randomBytes(_ count: Int) throws -> Data {
    var bytes = [UInt8](repeating: 0, count: max(1, min(count, 1024)))
    let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    guard status == errSecSuccess else { throw QPError.make("rng_failed", "SecRandomCopyBytes failed (\(status))") }
    return Data(bytes)
  }

  static func biometricStatus() -> [String: Any] {
    let ctx = LAContext()
    var error: NSError?
    let ok = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
    var available = ok
    var enrolled = ok
    if let laError = error as? LAError {
      switch laError.code {
      case .biometryNotEnrolled: available = true; enrolled = false
      case .biometryLockout: available = true; enrolled = true
      default: available = false; enrolled = false
      }
    }
    var type = "none"
    if ctx.biometryType == .faceID { type = "face" }
    else if ctx.biometryType == .touchID { type = "fingerprint" }
    else if #available(iOS 17.0, macOS 14.0, *), ctx.biometryType == .opticID { type = "iris" }
    return ["available": available, "enrolled": enrolled, "type": type]
  }
}
