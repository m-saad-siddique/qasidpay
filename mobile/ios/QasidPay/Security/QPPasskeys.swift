import Foundation
import AuthenticationServices
import UIKit

/// Platform passkeys (iCloud Keychain) through AuthenticationServices.
/// Input: the server's WebAuthn options JSON (PublicKeyCredentialRequestOptions / CreationOptions, optionally
/// wrapped in {"publicKey": …}). Output: WebAuthn L3 `PublicKeyCredential.toJSON()` shape, base64url fields,
/// which the backend's webauthn gem verifies exactly like a browser credential.
/// Needs the Associated Domains entitlement `webcredentials:<rp id>` and an apple-app-site-association file
/// on that domain (see BUILD-IOS.md) - Apple refuses passkeys for an RP the app is not associated with.
@available(iOS 15.0, *)
final class QPPasskeys: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
  private static var inFlight: QPPasskeys?
  private let completion: QPCompletion
  private var controller: ASAuthorizationController?

  private init(completion: @escaping QPCompletion) { self.completion = completion }

  private static func parse(_ json: String) throws -> [String: Any] {
    guard let data = json.data(using: .utf8),
          var obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw QPError.make("passkey_bad_options", "options are not a JSON object")
    }
    if let inner = obj["publicKey"] as? [String: Any] { obj = inner }
    return obj
  }

  static func get(_ requestJson: String, completion: @escaping QPCompletion) {
    DispatchQueue.main.async {
      do {
        let o = try parse(requestJson)
        guard let rpId = o["rpId"] as? String, let ch = (o["challenge"] as? String).flatMap(QPBase64.decodeURL) else {
          throw QPError.make("passkey_bad_options", "rpId and challenge are required")
        }
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
        let req = provider.createCredentialAssertionRequest(challenge: ch)
        req.userVerificationPreference = .required
        if let allow = o["allowCredentials"] as? [[String: Any]] {
          req.allowedCredentials = allow.compactMap { ($0["id"] as? String).flatMap(QPBase64.decodeURL) }
            .map { ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0) }
        }
        run(req, completion: completion)
      } catch {
        completion(nil, error as NSError)
      }
    }
  }

  static func create(_ requestJson: String, completion: @escaping QPCompletion) {
    DispatchQueue.main.async {
      do {
        let o = try parse(requestJson)
        guard let rp = o["rp"] as? [String: Any], let rpId = rp["id"] as? String,
              let user = o["user"] as? [String: Any], let name = user["name"] as? String,
              let uid = (user["id"] as? String).flatMap(QPBase64.decodeURL),
              let ch = (o["challenge"] as? String).flatMap(QPBase64.decodeURL) else {
          throw QPError.make("passkey_bad_options", "rp.id, user.id, user.name and challenge are required")
        }
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
        let req = provider.createCredentialRegistrationRequest(challenge: ch, name: name, userID: uid)
        req.userVerificationPreference = .required
        req.attestationPreference = .none // consumer default, same as the web (W1)
        if let display = user["displayName"] as? String, !display.isEmpty { req.displayName = display }
        run(req, completion: completion)
      } catch {
        completion(nil, error as NSError)
      }
    }
  }

  private static func run(_ request: ASAuthorizationRequest, completion: @escaping QPCompletion) {
    guard inFlight == nil else {
      completion(nil, QPError.make("passkey_busy", "another passkey request is in progress"))
      return
    }
    let me = QPPasskeys(completion: completion)
    let c = ASAuthorizationController(authorizationRequests: [request])
    c.delegate = me
    c.presentationContextProvider = me
    me.controller = c
    inFlight = me
    c.performRequests()
  }

  func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
    UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap { $0.windows }.first { $0.isKeyWindow }
      ?? ASPresentationAnchor()
  }

  func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
    defer { QPPasskeys.inFlight = nil }
    var out: [String: Any]
    if let a = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion {
      let id = QPBase64.url(a.credentialID)
      var response: [String: Any] = [
        "clientDataJSON": QPBase64.url(a.rawClientDataJSON),
        "authenticatorData": QPBase64.url(a.rawAuthenticatorData),
        "signature": QPBase64.url(a.signature),
      ]
      if !a.userID.isEmpty { response["userHandle"] = QPBase64.url(a.userID) }
      out = ["id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
             "response": response, "clientExtensionResults": [String: Any]()]
    } else if let r = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration {
      guard let att = r.rawAttestationObject else {
        completion(nil, QPError.make("passkey_failed", "no attestation object"))
        return
      }
      let id = QPBase64.url(r.credentialID)
      out = ["id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
             "response": ["clientDataJSON": QPBase64.url(r.rawClientDataJSON), "attestationObject": QPBase64.url(att),
                          "transports": ["internal", "hybrid"]],
             "clientExtensionResults": [String: Any]()]
    } else {
      completion(nil, QPError.make("passkey_failed", "unexpected credential type"))
      return
    }
    guard let data = try? JSONSerialization.data(withJSONObject: out), let json = String(data: data, encoding: .utf8) else {
      completion(nil, QPError.make("passkey_failed", "could not encode the credential"))
      return
    }
    completion(json, nil)
  }

  func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
    defer { QPPasskeys.inFlight = nil }
    let code = (error as? ASAuthorizationError)?.code
    completion(nil, code == .canceled
      ? QPError.make("presence_cancelled", "user cancelled the passkey prompt", underlying: error)
      : QPError.make("passkey_failed", "passkey request failed", underlying: error))
  }
}
