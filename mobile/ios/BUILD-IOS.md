# Building the QasidPay iOS app (needs a Mac with Xcode)

The iOS project was written on a Mac **without Xcode**, so it has never been built with `xcodebuild`.
What was checked here: every Swift file type-checks against the Mac Catalyst UIKit SDK at the iOS 15.1
deployment target, the ObjC++ module compiles against the codegen-generated `NativeQasidSecuritySpec`
protocol with no missing or mismatched methods, and all plists pass `plutil -lint`. Expect at most small
fixes on the first real build (see "Things a first build may flag").

## 1. Toolchain

* Xcode 16.x or 26.x (iOS 18/26 SDK), with an iOS Simulator runtime (`xcodebuild -downloadPlatform iOS`).
* Node 22 (`nvm use 22`), Ruby 3.x with Bundler, CocoaPods (the template's `Gemfile`: `bundle install`).
* **Put the repo in a path without spaces** (e.g. `~/src/qasidpay`). React Native codegen runs
  `find <project> -name "*.xcodeproj"` unquoted; in "AI Training/…" it fails (seen while generating the spec).

## 2. Install and build

```sh
cd mobile
npm ci
cd ios
bundle install
bundle exec pod install          # runs codegen -> ReactCodegen/QasidSecuritySpec, links Hermes
open QasidPay.xcworkspace        # always the workspace, never the .xcodeproj
```

In Xcode, target **QasidPay → Signing & Capabilities**:
1. Team: your Apple Developer team. Bundle id `app.qasidpay.sandbox` (change it if taken).
2. Capabilities (already declared in `QasidPay/QasidPay.entitlements`, Xcode just needs the team to provision them):
   **Push Notifications**, **App Attest**, **Associated Domains** (`webcredentials:<your domain>`),
   **Keychain Sharing** (group `$(AppIdentifierPrefix)app.qasidpay.sandbox`, keeps items to this app only).

Command line:
```sh
# Simulator (Debug, Metro serves JS)
npx react-native start &
xcodebuild -workspace ios/QasidPay.xcworkspace -scheme QasidPay -configuration Debug \
  -destination 'platform=iOS Simulator,name=iPhone 16' -derivedDataPath ios/build build
# Release archive (Hermes bytecode bundle, stripped, dead-code stripped, dSYMs)
xcodebuild -workspace ios/QasidPay.xcworkspace -scheme QasidPay -configuration Release \
  -destination 'generic/platform=iOS' -archivePath ios/build/QasidPay.xcarchive archive
```
Release settings set in the project: `DEAD_CODE_STRIPPING`, `STRIP_INSTALLED_PRODUCT`, `STRIP_STYLE non-global`,
whole-module `-O`, `dwarf-with-dsym` (upload dSYMs to your crash reporter, never ship them). The "Bundle React
Native code and images" phase compiles JS to **Hermes bytecode** in Release, so the IPA contains no JS source.

## 3. Talking to the sandbox backend (https://localhost:8443)

The app pins Caddy's local root CA key (`Info.plist → NSAppTransportSecurity → NSPinnedDomains`), so the
simulator must also **trust** that root:
```sh
cd <repo>   # the qasidpay Rails app
docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > /tmp/caddy-root.crt   # public cert only
xcrun simctl boot "iPhone 16"
xcrun simctl keychain booted add-root-cert /tmp/caddy-root.crt
```
The simulator shares the Mac's network, so `https://localhost:8443` reaches Caddy directly. A physical
iPhone needs a real hostname (e.g. `qasidpay.local` via mDNS or a tunnel), the root installed as a
profile and enabled in Settings → General → About → Certificate Trust Settings, and the pin set moved
to that hostname.

Pins (SPKI SHA-256, base64) — the same pair is used by Android:
* `Tm5s7Dg8VrKYwU4CeIgRJl31sosZ5et8mGMFJz2H6Qg=` — "Caddy Local Authority - 2026 ECC Root" (valid to 2036)
* `5sFeKJ5rWKbM7bNoiy+SRMGIirUcJi0hJkhzOmHPhlQ=` — backup pin. Placeholder: a P-256 key generated for this
  purpose whose private half was destroyed after hashing. In production the backup is a CA key generated
  offline (HSM / key ceremony) and kept in a safe, so a CA rotation never needs an emergency app release.
If you recreate the Caddy data volume, the root changes: recompute with
`openssl x509 -in root.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`.

## 4. App Attest (real)

* Enable the App Attest capability; `com.apple.developer.devicecheck.appattest-environment` is
  `development` (Xcode builds) — set `production` for TestFlight/App Store.
* Flow in `QPIntegrity.requestToken`: enrolment → `generateKey` + `attestKey(keyId, clientDataHash)` with
  `clientDataHash = SHA256(UTF-8 of requestHash hex)`; token `attestation.<base64url CBOR>`, `keyId`.
  Later calls → `generateAssertion` → `assertion.<base64url CBOR>`.
* Server side: give the backend your **Team ID** and bundle id (App ID `TEAMID.app.qasidpay.sandbox`; the
  verifier checks `rpIdHash = SHA256(App ID)`), and switch it off sandbox mode (`MOBILE_ATTESTATION=real`).
  Apple's App Attest root CA is public (https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem).
* Optional: Apple's fraud metric (receipt refresh at `data.appattest.apple.com`) needs the receipt from the
  attestation and your App Store Connect key.
* **Limit:** App Attest is not supported on the Simulator (and some older devices): `isSupported` is false and
  the module sends the **sandbox token** instead — `base64url(JSON{request_hash,package,signature_sha256,nonce,ts})`
  + `.` + device-key signature over that base64url string. The backend accepts it only in sandbox mode and
  never grants it more than the `basic` verdict.

## 5. Push (APNs)

* Apple Developer → Keys → create an **APNs auth key** (.p8, Key ID, Team ID). Store it in the vault
  (`secret/qasidpay/app` → `apns_key_p8`, `apns_key_id`, `apns_team_id`), never in the repo or env.
* The backend signs an ES256 JWT (kid = Key ID, iss = Team ID, iat ≤ 1 h old) and POSTs to
  `https://api.sandbox.push.apple.com/3/device/<token>` (production: `api.push.apple.com`) with
  `apns-topic: app.qasidpay.sandbox`, `apns-push-type: alert`.
* Payloads carry **no PII** — `{"aps":{"alert":{"title":"QasidPay","body":"You have a new notification"},"mutable-content":1},"nid":"<id>"}`;
  the app fetches the real content over the signed API.
* The app asks permission and registers in `getPushToken()`; the token arrives in
  `AppDelegate.didRegisterForRemoteNotificationsWithDeviceToken` → hex → `{provider:"apns", token}`.
  Without the entitlement or APNs access, `getPushToken()` resolves `null` after 6 s and the app uses the
  sandbox push inbox (`GET /api/v1/mobile/push/inbox`) with local notifications.

## 6. Passkeys (platform, iCloud Keychain)

* Passkeys need a real domain: WebAuthn RP ID = that domain, entitlement `webcredentials:<domain>`
  (currently `sandbox.qasidpay.example` — replace it), and the domain must serve over HTTPS:
  ```json
  // https://<domain>/.well-known/apple-app-site-association   (Content-Type: application/json, no redirect)
  {"webcredentials": {"apps": ["<TEAMID>.app.qasidpay.sandbox"]}}
  ```
  During development add `?mode=developer` to the entitlement entry (`webcredentials:<domain>?mode=developer`)
  and enable Settings → Developer → Associated Domains Development.
* `localhost` cannot be associated, so on the sandbox the app signs in with password (+ TOTP) and then relies
  on the device-bound Secure Enclave keys + Face ID; the passkey code path is complete for a real domain.

## 7. Security features on iOS (for the MASVS mapping)

| Feature | Implementation |
|---|---|
| Device key / presence key | Secure Enclave P-256 (`QPKeys`); presence key `.biometryCurrentSet` (dies when Face ID changes); Simulator falls back to a software Keychain key, reported `software` |
| Secure storage | Keychain only, `ThisDeviceOnly`, never synchronised; auth items `.biometryCurrentSet` + `WhenPasscodeSetThisDeviceOnly` (`QPSecureStore`) |
| Integrity signals | jailbreak paths/symlinks/URL schemes/sandbox write, `DYLD_INSERT_LIBRARIES`, hook dylibs (Frida, Substrate, libhooker, ElleKit…), Frida port 27042, `P_TRACED`, Simulator (`QPIntegrity`) — risk input only |
| Screen privacy | app-switcher cover always; sensitive screens re-hosted into a secure-text-field canvas (blank in screenshots/recordings) + overlay while `UIScreen.isCaptured` (`QPScreenGuard`) |
| Clipboard | `UIPasteboard` `.localOnly` (no Universal Clipboard) + `.expirationDate` |
| Camera flows | native modal VCs: QR (`AVCaptureMetadataOutput`), liveness (Vision landmarks: yaw, eye aspect, mouth width; one face only), CNIC photo; JPEGs re-encoded without EXIF |
| Privacy manifest | `PrivacyInfo.xcprivacy`: required-reason APIs used by React Native + declared collected data (name, email, photos for KYC, payment/financial info, device id), no tracking |

## 8. Things a first build may flag

* `QasidPay-Swift.h` is imported from `QasidSecurity.mm`; if you enable `USE_FRAMEWORKS`, keep the module
  name `QasidPay` or update the import.
* Vision `yaw` sign on the mirrored front camera: `turn_left` expects a negative yaw with `.leftMirrored`. If
  testers report left/right swapped on a device, flip the two comparisons in `QPLivenessViewController`.
* The secure-canvas trick relies on UIKit's private canvas subview of a secure `UITextField` (found by class
  name containing "Canvas", fallback to the last sublayer). If a future iOS changes it, sensitive screens still
  get the capture overlay and the app-switcher cover.
* NSPinnedDomains together with `NSAllowsLocalNetworking`: verify on the simulator that a request to
  `https://localhost:8443` with a different CA fails (`curl`-style MITM with mitmproxy's CA installed). If ATS
  does not enforce pins for local hosts, use a non-local hostname for the sandbox (§3).
