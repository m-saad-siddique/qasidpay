import Foundation
import UIKit
import LocalAuthentication

/// @objc facade the ObjC++ Turbo Module (QasidSecurity.mm) calls. Every async method ends with a
/// completion(result, error); results are Foundation types that bridge straight to JS.
/// Work that can block (Secure Enclave signing behind a prompt, Keychain reads) runs on `work`, never on main.
@objc(QPSecurityCore)
public final class QPSecurityCore: NSObject {
  @objc public static let shared = QPSecurityCore()
  private let work = DispatchQueue(label: "app.qasidpay.security", qos: .userInitiated)

  // MARK: keys

  @objc public func getKeyInfo(_ completion: @escaping QPCompletion) {
    work.async {
      let d = QPKeys.exists(QPKeys.deviceAlias), p = QPKeys.exists(QPKeys.presenceAlias)
      let level = d ? (QPKeys.secureEnclaveAvailable ? "secure_enclave" : "software") : "none"
      completion(["hasDeviceKey": d, "hasPresenceKey": p, "securityLevel": level], nil)
    }
  }

  /// iOS has no per-key attestation certificate chain; device genuineness comes from App Attest
  /// (requestIntegrityToken), so deviceAttestation/presenceAttestation are empty arrays here.
  @objc public func generateKeys(_ challengeB64: String, completion: @escaping QPCompletion) {
    work.async {
      do {
        QPIntegrity.resetAppAttest() // a new enrolment always gets a fresh App Attest key + attestation
        let (dev, level) = try QPKeys.generate(QPKeys.deviceAlias, requirePresence: false)
        let (pres, _) = try QPKeys.generate(QPKeys.presenceAlias, requirePresence: true)
        completion([
          "devicePublicKey": try QPKeys.spkiBase64(dev),
          "presencePublicKey": try QPKeys.spkiBase64(pres),
          "deviceAttestation": [String](),
          "presenceAttestation": [String](),
          "securityLevel": level,
        ], nil)
      } catch {
        QPKeys.delete(QPKeys.deviceAlias)
        QPKeys.delete(QPKeys.presenceAlias)
        completion(nil, error as NSError)
      }
    }
  }

  @objc public func deleteKeys(_ completion: @escaping QPCompletion) {
    work.async {
      QPKeys.delete(QPKeys.deviceAlias)
      QPKeys.delete(QPKeys.presenceAlias)
      QPIntegrity.resetAppAttest()
      completion(NSNull(), nil)
    }
  }

  @objc public func signDevice(_ payload: String, completion: @escaping QPCompletion) {
    work.async {
      do { completion(try QPKeys.sign(alias: QPKeys.deviceAlias, payload: payload), nil) } catch { completion(nil, error as NSError) }
    }
  }

  @objc public func signPresence(_ payload: String, title: String, subtitle: String, completion: @escaping QPCompletion) {
    work.async {
      let ctx = LAContext()
      ctx.localizedReason = subtitle.isEmpty ? title : "\(title)\n\(subtitle)"
      ctx.localizedFallbackTitle = "" // biometrics only
      ctx.touchIDAuthenticationAllowableReuseDuration = 0 // every money approval is a fresh match
      do { completion(try QPKeys.sign(alias: QPKeys.presenceAlias, payload: payload, context: ctx), nil) } catch { completion(nil, error as NSError) }
    }
  }

  // MARK: storage

  @objc public func secureSet(_ key: String, value: String, requireAuth: Bool, completion: @escaping QPCompletion) {
    work.async {
      do { try QPSecureStore.set(key, value: value, requireAuth: requireAuth); completion(NSNull(), nil) } catch { completion(nil, error as NSError) }
    }
  }

  @objc public func secureGet(_ key: String, requireAuth: Bool, prompt: String, completion: @escaping QPCompletion) {
    work.async {
      do { completion(try QPSecureStore.get(key, requireAuth: requireAuth, prompt: prompt) ?? NSNull(), nil) } catch { completion(nil, error as NSError) }
    }
  }

  @objc public func secureDelete(_ key: String, completion: @escaping QPCompletion) {
    work.async { QPSecureStore.delete(key); completion(NSNull(), nil) }
  }

  @objc public func secureWipe(_ completion: @escaping QPCompletion) {
    work.async {
      QPSecureStore.wipe()
      QPKeys.delete(QPKeys.deviceAlias)
      QPKeys.delete(QPKeys.presenceAlias)
      QPIntegrity.resetAppAttest()
      completion(NSNull(), nil)
    }
  }

  // MARK: platform

  @objc public func randomBytesB64Url(_ length: Int, completion: @escaping QPCompletion) {
    do { completion(QPBase64.url(try QPSecureStore.randomBytes(length)), nil) } catch { completion(nil, error as NSError) }
  }

  @objc public func biometricStatus(_ completion: @escaping QPCompletion) {
    completion(QPSecureStore.biometricStatus(), nil)
  }

  @objc public func collectSignals(_ completion: @escaping QPCompletion) {
    DispatchQueue.main.async { completion(QPIntegrity.collectSignals(), nil) }
  }

  /// cloudProjectNumber is Android-only (Play Integrity) and ignored here.
  @objc public func requestIntegrityToken(_ requestHashHex: String, completion: @escaping QPCompletion) {
    work.async { QPIntegrity.requestToken(requestHashHex: requestHashHex, completion: completion) }
  }

  @objc public func setSecureScreen(_ enabled: Bool) { QPScreenGuard.shared.setSecure(enabled) }

  @objc public func copySensitive(_ text: String, clearAfterMs: Double) { QPScreenGuard.shared.copySensitive(text, clearAfterMs: clearAfterMs) }

  // MARK: camera

  @objc public func scanQr(_ completion: @escaping QPCompletion) {
    DispatchQueue.main.async {
      let vc = QPQrScannerViewController()
      vc.completion = { code in completion(code ?? NSNull(), nil) }
      QPCamera.present(vc, reject: completion)
    }
  }

  @objc public func captureLiveness(_ challenges: [String], completion: @escaping QPCompletion) {
    DispatchQueue.main.async {
      let vc = QPLivenessViewController()
      vc.challenges = challenges
      vc.completion = { result, error in completion(result, error) }
      QPCamera.present(vc, reject: completion)
    }
  }

  @objc public func captureDocument(_ side: String, completion: @escaping QPCompletion) {
    DispatchQueue.main.async {
      let vc = QPDocumentViewController()
      vc.side = side
      vc.completion = { b64, error in completion(b64, error) }
      QPCamera.present(vc, reject: completion)
    }
  }

  // MARK: notifications / passkeys

  @objc public func showLocalNotification(_ id: String, title: String, body: String) {
    QPPushStore.shared.showLocal(id: id, title: title, body: body)
  }

  @objc public func getPushToken(_ completion: @escaping QPCompletion) {
    DispatchQueue.main.async { QPPushStore.shared.pushToken(completion: completion) }
  }

  @objc public func passkeyGet(_ requestJson: String, completion: @escaping QPCompletion) {
    if #available(iOS 15.0, *) { QPPasskeys.get(requestJson, completion: completion) }
    else { completion(nil, QPError.make("passkey_unsupported", "passkeys need iOS 15 or newer")) }
  }

  @objc public func passkeyCreate(_ requestJson: String, completion: @escaping QPCompletion) {
    if #available(iOS 15.0, *) { QPPasskeys.create(requestJson, completion: completion) }
    else { completion(nil, QPError.make("passkey_unsupported", "passkeys need iOS 15 or newer")) }
  }
}
