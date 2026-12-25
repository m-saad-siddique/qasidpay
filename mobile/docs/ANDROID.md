# QasidPay Android (W12): native security module, build and real-world setup

The Android side is the `QasidSecurity` Turbo Native Module. It is written in Kotlin and lives in
`android/app/src/main/java/app/qasidpay/sandbox/security/`. The native camera screens are in `.../camera/`.
The JS spec is `src/native/NativeQasidSecurity.ts`, and the wire formats are in `docs/PROTOCOL.md`.

## What runs where

| Piece | File | Real or sandbox |
|---|---|---|
| Device + presence signing keys. EC P-256 in the Android Keystore: **StrongBox** when present, else the TEE. Non-exportable, with key attestation using the server challenge (base64url-decoded). The presence key needs BIOMETRIC_STRONG **on every use** and is invalidated when a new biometric is enrolled | `KeyManager.kt` | real |
| Biometric prompt bound to a `CryptoObject` (Signature / Cipher). A "success" with no crypto object is never trusted | `BiometricGate.kt` | real |
| Secure storage. AES-256-GCM Keystore keys `qp_store_v1` (no auth) and `qp_unlock_v1` (auth per use, biometric or device PIN). Only IV + ciphertext go in private SharedPreferences, and the slot name is the GCM AAD | `SecureStore.kt` | real |
| Integrity signals: root, emulator, debugger/TracerPid, debuggable, Frida (maps, threads, ports), Xposed/LSPosed, adb/dev options, installer, signing-cert SHA-256, patch level | `IntegritySignals.kt`, `SignalRules.kt` | real; risk input only |
| Play Integrity Standard API (`prepareIntegrityToken` → `request(requestHash)`) | `IntegrityTokens.kt` | real code; used when a cloud project number is set and Play services work |
| Sandbox integrity token: `b64url(JSON) + "." + b64url(device-key DER sig over the b64url JSON text)` | `IntegrityTokens.kt`, `Encoding.kt` | sandbox fallback (the server caps it at verdict `device`) |
| TLS pinning, layer 1: `res/xml/network_security_config.xml`. No cleartext, user CAs are not trusted, the bundled Caddy root is the only trust anchor for the API host, and there is a pin-set (primary + backup) | xml | real |
| TLS pinning, layer 2: OkHttp `CertificatePinner` with the same pins, TLS 1.3/1.2 | `PinnedOkHttpFactory.kt` | real |
| FLAG_SECURE on sensitive screens + the recents thumbnail disabled app-wide (API 33+) | module + `MainActivity.kt` | real |
| Clipboard: `EXTRA_IS_SENSITIVE` (API 33+). Cleared after the timeout, but only if the clip is still ours | module | real |
| QR scan (CameraX + ML Kit bundled barcode, QR only) | `QrScanActivity.kt` | real, on-device |
| Liveness (ML Kit bundled face model: blink / turn_left / turn_right / smile, exactly one face, the same tracking id for the whole session, selfie ≤ 480 px without EXIF) | `LivenessActivity.kt` | real detection; the NADRA BVS match is sandbox |
| CNIC capture (ID-1 frame guide, JPEG ≤ 1280 px, nothing written to disk) | `DocumentActivity.kt` | real |
| Local notifications (`qasidpay_alerts`, PRIVATE lock-screen visibility with a generic public version) | `LocalNotifications.kt` | real; fed by the sandbox push inbox |
| Push token | module `getPushToken` | returns `null` (FCM is not configured), so the app polls the sandbox inbox |
| Passkeys (Credential Manager) | `Passkeys.kt` | real code; needs a real domain with assetlinks |

### Promise rejection codes (for the JS side)
- `presence_cancelled`: the user dismissed the biometric prompt.
- `key_invalidated`: biometrics changed. The app must re-enroll the device, and `secureGet` deletes the dead entry.
- `no_key`: there is no key to use.
- `no_activity`: there is no foreground activity to show the prompt on.
- `presence_required`: the Keystore refused because the user was not authenticated.
- `biometric_error_<n>`: lockout, no hardware, and so on.
- `camera_permission_denied` / `camera_unavailable`: the camera can't be used.
- `passkey_cancelled` / `passkey_error:<Class>`: the passkey flow was cancelled or failed.
- `error`: anything else. The message is only the exception class.

When the user cancels a camera screen, `scanQr` / `captureLiveness` / `captureDocument` **resolve `null`**.
A liveness timeout of 60 s resolves with a partial result (`selfieJpegB64: ""`), so the server answers `liveness_failed`.

## Build here (macOS, no Android Studio needed)

```sh
cd mobile/android
export JAVA_HOME=/Library/Java/JavaVirtualMachines/temurin-25.jdk/Contents/Home ANDROID_HOME=~/Library/Android/sdk
./gradlew assembleDebug  --no-daemon          # app/build/outputs/apk/debug/app-debug.apk
./gradlew assembleRelease --no-daemon         # R8 + shrinkResources, Hermes bytecode, sandbox release key
./gradlew :app:testDebugUnitTest --no-daemon  # JVM tests: SPKI, sandbox token, pins, signal parsers
./gradlew --stop
```
Toolchain: Gradle 9.3.1, AGP from the RN 0.86 Gradle plugin, NDK 27.1.12297006, compileSdk 36, JDK 25 (or 17).
ABIs: `arm64-v8a,x86_64` (`gradle.properties`).

Run against the sandbox stack (`docker compose up -d` in the Rails repo) on an emulator or a USB device:
```sh
adb reverse tcp:8443 tcp:8443   # API: https://localhost:8443 (the cert is issued for localhost)
adb reverse tcp:8081 tcp:8081   # Metro (debug builds only; cleartext to localhost is allowed in debug only)
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Certificate pinning: the pins and how to rotate them

- **Primary:** `Tm5s7Dg8VrKYwU4CeIgRJl31sosZ5et8mGMFJz2H6Qg=`. This is the SPKI SHA-256 of "Caddy Local Authority - 2026 ECC Root" (valid to 2036). Caddy's `issuer internal` rotates leaf keys every 12 h and the intermediate every 7 days, so the stable root is pinned. A unit test recomputes the pin from `res/raw/qasidpay_sandbox_ca.pem`.
- **Backup:** `5sFeKJ5rWKbM7bNoiy+SRMGIirUcJi0hJkhzOmHPhlQ=`. It comes from a P-256 key whose private half was deleted, so it is a **placeholder** for the offline backup key.

In production the backup key is generated in an HSM or offline, and only its SPKI hash ships. The production pins are the issuing CA keys of the real domain plus that backup. A new app version ships before any rotation, and the `<pin-set expiration>` stops an old app from bricking itself.

The debug build uses the same pins. There are deliberately no `<debug-overrides>`. Debug only adds cleartext for Metro (`localhost`, `10.0.2.2`).

## Real Play Integrity

1. Link a Google Cloud project to the app in Play Console (App integrity → Play Integrity API) and enable the API.
2. Build with `./gradlew assembleRelease -PplayIntegrityProject=<cloud project number>`. This sets `BuildConfig.PLAY_INTEGRITY_PROJECT`. The JS side also receives the number from `GET /api/v1/mobile/config` and passes it to `requestIntegrityToken`.
3. On the server, create a service account with the Play Integrity role and put its JSON in the vault as `play_integrity_service_account`. Then set `MOBILE_ATTESTATION=real`. The backend calls `decodeIntegrityToken` and checks `requestHash`, `PLAY_RECOGNIZED`, `MEETS_DEVICE_INTEGRITY` (or STRONG) and the licensing verdict.
4. For key attestation, the server already verifies the chain against Google's hardware attestation roots.

## Real FCM push

1. Create a Firebase project and add the Android app `app.qasidpay.sandbox`. Put `google-services.json` in `android/app/`.
2. Add `com.google.gms:google-services` to the root buildscript and `apply plugin: "com.google.gms.google-services"` to the app. Add `com.google.firebase:firebase-messaging`.
3. In the module, return the FCM token from `getPushToken` (`FirebaseMessaging.getInstance().token`) with `provider: "fcm"`. Show incoming data messages through `LocalNotifications.show` on the same channel.
4. On the server, put the service-account JSON in the vault (FCM HTTP v1). Payloads are `{notification_id, title:"QasidPay", body:"You have a new notification"}` with no PII. The app then fetches the content over the signed API.

## Release signing

`app/release-sandbox.keystore` + `android/keystore.properties` are a **sandbox-only** EC P-256 key, gitignored and chmod 600. If either is missing, the release build falls back to the debug key.

In production, use **Play App Signing**. Google holds the app signing key. The upload key lives in the CI secret store, never on a laptop, and builds run with `-Pandroid.injected.signing.*`. The signing-cert SHA-256 goes to the server's allow-list, used by the sandbox verifier and key attestation `attestationApplicationId`, and to `assetlinks.json`.

## Passkeys on Android

Credential Manager needs `https://<rp-domain>/.well-known/assetlinks.json` with `delegate_permission/common.get_login_creds` for `app.qasidpay.sandbox` and the release signing-cert SHA-256. The server must accept the origin `android:apk-key-hash:<base64url(sha256(cert))>`.

`localhost` cannot be associated. In the sandbox, passkey sign-in therefore works in the browser, while the app enrolls with password + TOTP and then uses its hardware device keys. Those keys are a possession factor plus biometric presence, an equivalent of FIDO device binding.
