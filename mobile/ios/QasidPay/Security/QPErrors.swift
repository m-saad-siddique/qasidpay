import Foundation

/// Errors cross into JS as promise rejections: `code` is the stable string the app switches on
/// (e.g. `presence_cancelled`), `message` is for logs only and never contains secrets or PII.
public typealias QPCompletion = (Any?, NSError?) -> Void

enum QPError {
  static let domain = "QasidSecurity"

  static func make(_ code: String, _ message: String, underlying: Error? = nil) -> NSError {
    var info: [String: Any] = ["code": code, NSLocalizedDescriptionKey: message]
    if let underlying { info[NSUnderlyingErrorKey] = underlying }
    return NSError(domain: domain, code: 1, userInfo: info)
  }

  /// errSecUserCanceled (-128) / LAError user/app/system cancel -> presence_cancelled
  static func fromSecurity(_ cfError: CFError?, fallback: String) -> NSError {
    guard let cfError else { return make(fallback, fallback) }
    let err = cfError as Error as NSError
    let cancelCodes: Set<Int> = [-128, -2, -4, -9] // errSecUserCanceled, LAError.userCancel, .systemCancel, .appCancel
    if cancelCodes.contains(err.code) || err.domain == "com.apple.LocalAuthentication" && [-2, -4, -9].contains(err.code) {
      return make("presence_cancelled", "user cancelled the biometric prompt", underlying: err)
    }
    if err.domain == "com.apple.LocalAuthentication" && err.code == -8 { // biometryLockout
      return make("biometry_lockout", "biometrics locked: unlock the device with the passcode", underlying: err)
    }
    return make(fallback, "\(fallback) (\(err.domain) \(err.code))", underlying: err)
  }
}

enum QPBase64 {
  static func url(_ data: Data) -> String {
    data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  static func decodeURL(_ s: String) -> Data? {
    var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while b.count % 4 != 0 { b += "=" }
    return Data(base64Encoded: b)
  }

  /// Accepts standard or URL-safe base64, padded or not.
  static func decodeAny(_ s: String) -> Data? { Data(base64Encoded: s) ?? decodeURL(s) }
}
