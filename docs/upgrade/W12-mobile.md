# W12 — QasidPay mobile app (iOS + Android) with hardware-bound, signed requests

The mobile app lives in `mobile/` (React Native 0.86, TypeScript, New Architecture, Hermes). The backend
it needs lives under `/api/v1/mobile/*` in the Rails app. The wire contract is
[`mobile/docs/PROTOCOL.md`](../../mobile/docs/PROTOCOL.md); platform setup is in
[`mobile/docs/ANDROID.md`](../../mobile/docs/ANDROID.md) and [`mobile/ios/BUILD-IOS.md`](../../mobile/ios/BUILD-IOS.md).
Evidence: `docs/evidence/W12-*`.

## 1. Stack decision: React Native (bare) + own Turbo Native Module

| Option | Security | UX | Verdict |
|---|---|---|---|
| **React Native bare + TypeScript + own Kotlin/Swift Turbo Module** | Every request leaves through one JS client that hashes the exact body and asks the native module to sign it with a non-exportable Keystore/Secure Enclave key. Biometrics are bound to keys (`CryptoObject`, `SecAccessControl`). Native screens for the camera. | One codebase, native widgets, 60 fps, offline-capable | **chosen** |
| Hotwire Native (wraps the W5 web UI) | WebView requests carry cookies; a WebView cannot sign request bodies with a hardware key, so proof-of-possession would only cover the few native screens | Reuses W5 instantly | rejected for a money app |
| Expo (managed / prebuild) | Same native power after prebuild | Faster start | Brings ~40 modules we do not need. A bare app keeps the dependency surface small: 3 runtime JS deps (`react-native-svg`, `react-native-safe-area-context`, `qrcode-generator`) and no navigation/storage/crypto libraries |
| Fully native (Kotlin + SwiftUI) | Same | Best | Two UI codebases for one team |

Industry practice is the same: Revolut, Coinbase and Shopify ship RN or native shells, and every serious
banking app keeps keys, biometrics and camera code native. No secret ever reaches JS. JS only sees public
keys, signatures and opaque tokens. The navigator, keypad, QR renderer and SHA-256 are in-house TypeScript
(fewer supply-chain risks, all unit-tested).

## 2. What was built

**App (`mobile/`)**
- **Onboarding and sign-in**: passkey first (Android Credential Manager / iOS `ASAuthorization`), password +
  TOTP as fallback. Then **enrollment**: two hardware keys with key attestation over the server challenge, a
  Play Integrity / App Attest token (sandbox token when unavailable), integrity signals, and one biometric
  prompt that proves the presence key works.
- **Biometric unlock + auto-lock**: the app locks after 2 min in the background or idle. The server enforces
  it as well: a refresh token idle > 10 min is only redeemed together with a **presence signature**
  (`TokenService::UNLOCK_AFTER`), so "unlock" is a server-verified biometric signature, not a local boolean.
- **Home**: multi-currency balance carousel, 4 one-tap actions, "pay again" people, recent activity, risk and
  cool-off banners. It refetches with `If-None-Match` (ETag → 304); nothing is cached on disk.
- **Send**: @handle/email/phone lookup + recent people, then the big-numeral keypad (string arithmetic, integer
  paisa), a confirm screen whose button names the outcome ("Send Rs 1,250.50 to Bilal"), and a receipt.
- **Scan & pay**: native CameraX + ML Kit (on-device, QR only) / AVFoundation scanner in a FLAG_SECURE screen.
  The server resolves the code (user, shop, request); a signed fixed amount is **enforced by the server**.
- **Receive**: QR drawn as one SVG path, optional signed fixed amount. **Requests**: incoming (pay/decline) and
  outgoing, plus new requests with a QR.
- **Cards**: card face, **reveal behind biometrics** (presence-signed, audited, FLAG_SECURE, hidden after 30 s or
  on backgrounding), sensitive clipboard copy that auto-clears, freeze (1 tap), unfreeze and raising the limit
  (presence), online/ATM/contactless switches.
- **Notifications** (ETag), sandbox push channel (signed inbox poll → local notifications), **statements**
  (6 months, from the ledger), **security & devices** (list, revoke others with presence), theme
  (system/light/dark) and Live/Sandbox book, sign out (server revoke + key and keystore wipe).
- **Biometric KYC**: identity form, then native liveness (ML Kit face / Apple Vision: blink, turn left/right,
  smile, exactly one face, same tracking id), CNIC photos and a presence-signed submit. It goes through banksim
  `POST /v1/nadra/bvs`, then the existing KYC application and the ops maker-checker.
- **Design**: W5 tokens mirrored 1:1 (`src/ui/theme.ts`, light + dark), the W5 icon sprite generated into
  `src/ui/icons.ts` (no emoji icons), avatars with the same 8 deterministic hues, 48–56 px targets, and
  accessibility roles/labels on every control.

**Native module `QasidSecurity`** (codegen spec `src/native/NativeQasidSecurity.ts`; Android Kotlin in
`android/app/src/main/java/app/qasidpay/sandbox/{security,camera}`; iOS ObjC++ → Swift in `ios/QasidPay/Security`):
keys, secure storage, biometrics, integrity signals, Play Integrity / App Attest, FLAG_SECURE / capture
shield, sensitive clipboard, QR/liveness/document cameras, local notifications, push token, passkeys.
Details: `ANDROID.md` table and `BUILD-IOS.md`.

**Backend (Rails)**
- Migration `20261221100001_create_w12_mobile.rb`: `mobile_devices`, `mobile_refresh_tokens`, `mobile_nonces`,
  `mobile_enrollments`, `mobile_push_messages`, BVS columns on `kyc_applications` (hashes + verdicts only).
- `app/services/mobile/`: `Signature` (QP-SIG-1, ES256, nonce cache), `TokenService` (5-min access tokens bound
  to device + family; rotating refresh tokens; reuse ⇒ family + device revoked; 2 s race grace; idle unlock),
  `Enrollment`, `KeyAttestation` (Android chain → Google roots, KeyDescription ASN.1), `PlayIntegrity`
  (`decodeIntegrityToken`), `AppAttest` (CBOR, Apple root, nonce, counter), `Attestation` (dispatcher +
  sandbox verifier), `RiskPolicy` (signals can only raise risk → `RiskEngine.flag`), `Push` (sandbox inbox,
  real FCM HTTP v1 + APNs token auth coded, no-PII payloads), `BiometricKyc`, `ActivityFeed`, `Statement`.
- Controllers `app/controllers/api/v1/mobile/*` (18), `MobileDevicePolicy` (Pundit), `MobilePushJob`
  (5 s batched sweep + nonce purge, `config/recurring.yml`), Rack::Attack throttles per `QP-Device`, the
  OpenAPI spec (`ApiSpec::OPS`, `/api/v1/openapi.json`), banksim `POST /v1/nadra/bvs`, a "Mobile devices"
  card with Revoke on the web **Security** page, and BVS results on the ops KYC page.
- Body caps: 64 KB (12 MB for KYC) in `Mobile::BaseController#limit_body_size!` **and** at the Caddy edge.

## 3. Security model

### Request signing (proof of possession)
Every call except config, sign-in and enroll carries `QP-Signature` = ES256 by the **device key** over
`QP-SIG-1 | METHOD | path?query | SHA-256(body) | timestamp | nonce | device id | SHA-256(access token)`.
The server checks, in order: device active → timestamp ±60 s (it returns `QP-Server-Time`, and the client
self-corrects) → signature → nonce unseen (Postgres `INSERT … ON CONFLICT`, 5 min) → token bound to this
device and its current family → presence rule. A stolen bearer token alone gets 401; a stolen refresh token
cannot be used from another device and, if replayed, revokes everything. Model: DPoP (RFC 9449) plus HTTP
Message Signatures (RFC 9421). The canonical string is proven byte-identical between TS and Ruby with golden
vectors (incl. non-ASCII bodies).

### Step-up = biometric key over the same canonical string
`QP-Presence-Signature` is signed by a second key that needs `BIOMETRIC_STRONG` for **every use**
(`setUserAuthenticationParameters(0, …)`, invalidated on new enrolments; iOS `.biometryCurrentSet`). Because
the body hash is in the signed string, the approval binds amount + payee (PSD2 RTS art. 5 dynamic linking).
It is required above Rs 10,000, always for card reveal, unfreeze, raising limits, revoking another phone and
KYC, and for every money-out while device risk is `medium`. A failed guard answers **before** `idempotent(...)`,
so the app retries with the **same** Idempotency-Key and the same body.

### Threat table

| Threat (STRIDE) | Attack | Control | Proof |
|---|---|---|---|
| Spoofing | Steal access token (logs, proxy, malware) | Token useless without the device key signature; 5 min TTL | e2e "bearer token alone", "stolen token signed by another key" |
| Spoofing | Steal refresh token from a backup or disk | Stored under a Keystore key, excluded from backup; refresh must be device-signed; reuse ⇒ family + device revoked + alert | e2e "replaying the OLD refresh token"; test "presented by a different device" |
| Spoofing | Phished password on a new phone | New phone needs TOTP/passkey; without a strong factor: 24 h cool-off for money-out; notification on all devices + web | e2e "TOTP user cannot enroll with the password alone", cool-off answers |
| Tampering | Change amount/payee in transit or in a hooked app | Body hash signed; presence over the exact body; signed QR amount checked server-side | e2e "approval of a DIFFERENT amount", "tampered body"; test `signed_amount_mismatch` |
| Tampering | Replay a captured request | Nonce cache + ±60 s window | e2e "replayed request", "10-minute-old request" |
| Repudiation | "I never paid" | Audit log with device id; presence signature = biometric proof | `AuditLog mobile.*` |
| Info disclosure | Screenshots, screen recording, recents thumbnail | FLAG_SECURE / recents blank (API 33+), iOS capture shield; card details auto-hide | native module |
| Info disclosure | Clipboard sniffing | `EXTRA_IS_SENSITIVE`, auto-clear only if the clip is still ours; iOS local-only + expiry | native module |
| Info disclosure | MITM with a user-installed CA | network-security-config trusts only the bundled Caddy root for the API host + pin-set (primary + backup), OkHttp `CertificatePinner`; iOS `NSPinnedDomains` | `SecurityUnitTest.pinOfCaddyRootIsTheShippedPin` |
| Info disclosure | KYC images retained | Hashed and sent to the BVS only; never stored | `w12_mobile_features_test` "images never stored" |
| DoS | Huge bodies, request floods | 64 KB / 12 MB caps (edge + app), Rack::Attack per device / IP / email | test "oversized bodies are refused" |
| Elevation | Rooted/Frida-hooked phone drains the wallet | Attestation verdict + signals ⇒ risk `high` ⇒ money-out 403 + RiskAlert; client signals can only raise risk | e2e "Frida at enrollment → risk high … refused" |
| Elevation | Use someone else's device/card id | Pundit + user scoping, 404 | tests "another user's device is 404", "someone else's card is 404" |

### OWASP MASVS v2 (L2 + R) / MASTG mapping

| MASVS | Control in QasidPay | Where |
|---|---|---|
| STORAGE-1/2 | Secrets only in Keystore/Keychain-backed storage (AES-GCM, ThisDeviceOnly); no AsyncStorage dependency; `allowBackup=false` + data-extraction rules; no PII in logs (only exception class names are surfaced) | `SecureStore.kt`, `QPSecureStore.swift`, `res/xml/*rules.xml` |
| CRYPTO-1/2 | Platform crypto only (ES256 in TEE/StrongBox/SE, AES-256-GCM); keys non-exportable, purpose-bound; SHA-256 in TS against NIST vectors | `KeyManager.kt`, `QPKeys.swift`, `sha256.ts` |
| AUTH-1 | Server-side auth: signed requests, short-lived device-bound tokens, rotation + reuse detection | `Mobile::Signature`, `TokenService` |
| AUTH-2 | Biometrics bound to a `CryptoObject` / `SecAccessControl` (MASTG-TEST-0018) and verified server-side | `BiometricGate.kt`, presence key |
| AUTH-3 | Step-up for sensitive operations, bound to the transaction | §3 |
| NETWORK-1/2 | TLS 1.3 at the edge, no cleartext, pinning with backup pins + expiry, user CAs not trusted | `network_security_config.xml`, `PinnedOkHttpFactory.kt`, Info.plist |
| PLATFORM-1/2/3 | Exported components minimal; camera screens not exported; FLAG_SECURE; clipboard hygiene; no WebViews | `AndroidManifest.xml` |
| CODE-1/2/3/4 | minSdk 24, targetSdk 36; dependencies pinned (package-lock, Gradle); input validation server-side | `build.gradle`, `package-lock.json` |
| RESILIENCE-1 | Root/jailbreak, emulator, debugger, hook (Frida/Xposed/Substrate) detection → server risk input | `IntegritySignals.kt`, `QPIntegrity.swift`, `RiskPolicy` |
| RESILIENCE-2 | App integrity: Play Integrity / App Attest, signing-cert digest in key attestation | `IntegrityTokens.kt`, `AppAttest` |
| RESILIENCE-3 | R8 full mode + resource shrinking, Hermes bytecode (no plain JS in the APK), iOS dead-code stripping | `app/build.gradle`, `proguard-rules.pro` |
| RESILIENCE-4 | Debugger/tracer detection (TracerPid, `P_TRACED`) | signals |
| PRIVACY-1..4 | Data minimisation (BVS hashes only), iOS privacy manifest, no tracking SDKs | `PrivacyInfo.xcprivacy` |

## 4. Verification (what ran here)

| Check | Result | Evidence |
|---|---|---|
| Live API e2e with the app's own client and software P-256 keys (enroll, signed calls, idempotency, ETag/304, replay, tamper, skew, stolen token, refresh reuse ⇒ revoke, Frida ⇒ blocked, sign out) | **29/29 pass** (2026-12-22, after the §7 fixes; was 25/25) on the redeployed stack (the 2 high-value steps are stopped earlier by the new-device cool-off, also a 403) | `docs/evidence/W12-api-e2e.txt` |
| Jest unit tests (SHA-256 NIST, canonical string = server golden vectors, money parsing, QR classification, client retry/refresh/presence semantics, refresh-race recovery) | **27/27 pass** (2026-12-22), `tsc` 0 errors (the esbuild-only RN-web preview `web/` is excluded from the app typecheck) | `docs/evidence/W12-jest.txt` |
| Android JVM unit tests (SPKI encoding, sandbox token verifies like the server, shipped pin = Caddy root, signal parsers) | 7/7 | `docs/evidence/W12-android-build.txt` |
| Android debug + **release (R8-minified)** APK builds | debug 115 MB, release 66.6 MB (dex 20.5 MB → 4.2 MB), v2-signed, `allowBackup=false`, cleartext off, camera activities not exported | `docs/evidence/W12-android-build.txt` |
| Rails tests (W12: 37 tests across security, features, services) + full suite, Brakeman | **Brakeman 0**. Full suite 405 runs: all W12 tests pass. 4 failures, all in W8/W6 in-progress files (listed in the file) | `docs/evidence/W12-backend-ci.txt` |
| LedgerVerifier test + live | live **all green**. test: every money check green; W8's `audit_chain` was red during a W8 tamper drill (`w8-watch-tamper`), see file | `docs/evidence/W12-verifier.txt` |
| Screens: **RN-web preview** (the same React components rendered by react-native-web, native module mocked, data recorded from the live API; every image carries an "RN-web preview" label) - 17 screens × light/dark | 34 PNGs | `docs/evidence/W12-screens/` |

## 5. Run it

```sh
# backend (Docker)
bin/dlock docker compose build web && bin/dlock docker compose run --rm migrate && bin/dlock docker compose up -d web jobs banksim caddy

# app: JS tests, typecheck, API e2e against the running stack
cd mobile && npm ci && npx jest && npx tsc --noEmit
npx tsc -p e2e/tsconfig.json --outDir /tmp/qp-e2e
NODE_EXTRA_CA_CERTS=android/app/src/main/res/raw/qasidpay_sandbox_ca.pem node /tmp/qp-e2e/e2e/api-e2e.js

# Android (JDK 25 + Gradle 9.3.1 + NDK 27.1 work here)
cd android && export JAVA_HOME=/Library/Java/JavaVirtualMachines/temurin-25.jdk/Contents/Home ANDROID_HOME=~/Library/Android/sdk
./gradlew assembleDebug assembleRelease :app:testDebugUnitTest --no-daemon && ./gradlew --stop
adb reverse tcp:8443 tcp:8443 && adb install -r app/build/outputs/apk/release/app-release.apk
```
iOS: `mobile/ios/BUILD-IOS.md` (Mac with Xcode; pod install from a path without spaces).
Real Play Integrity, FCM, release signing, passkeys/assetlinks: `mobile/docs/ANDROID.md`. App Attest, APNs,
apple-app-site-association: `BUILD-IOS.md`. Server switch: `MOBILE_ATTESTATION=real` + vault secrets
`play_integrity_service_account`, FCM/APNs keys.

Icon sprite regeneration (keeps web and app on one icon set):
`python3 -c "…"` as in this doc's history: parse `<symbol id=…>` from `app/assets/images/icons.svg` into `mobile/src/ui/icons.ts`.

## 6. Could not run here (and why)

- **iOS build**: there is no Xcode on this Mac. The Swift/ObjC++ code type-checks against the Mac Catalyst SDK
  and the codegen protocol, and the plists lint; the first real `xcodebuild` may need small fixes (listed in BUILD-IOS.md).
- **Real Play Integrity / App Attest / FCM / APNs**: they need Google/Apple accounts and keys. The real code paths
  exist and are unit-tested with synthetic chains and tokens; the sandbox verifier caps its verdict at `device`.
- **Platform passkeys in the app**: they need a real domain with `assetlinks.json` / `apple-app-site-association`;
  `localhost` cannot be associated. The code is complete; in the sandbox, passkeys work in the browser, and the
  app enrolls with password + TOTP.
- The NADRA BVS is a deterministic sandbox in banksim, the same as the rest of W4's NADRA simulation.
- **Android emulator / on-device run**: the system image and AVD need about 6-8 GB, but the disk had only 5-9 GB
  free during this work, under the brief's safety margin. So the APKs are built, signed and inspected but not
  installed. The UI evidence is the labelled RN-web preview, and the protocol is proven by the live e2e (same
  `ApiClient`, software keys in place of the Keystore). Hardware-key behaviour is covered by the JVM unit tests
  plus code review, not by a device run.
- **Physical biometrics / camera (liveness, CNIC, QR)**: these need a device. The camera activities are built
  into the APK. The preview shows their entry screens only.

## 7. W8 red-team findings: fixed (2026-12-22)

The W8 red team (`docs/upgrade/W8-redteam.md`, "Open items") reported three mobile issues. All three are fixed, with tests.

| # | Finding | Fix | Tests |
|---|---|---|---|
| 1 | `POST /api/v1/mobile/auth/passkey` with a `credential_json` that is not a JSON object (e.g. `[1,2]`) gave a **500** (`cred.to_h`, fuzz fz-06). | `AuthController#passkey_credential` (`app/controllers/api/v1/mobile/auth_controller.rb:44`) shape-checks the PublicKeyCredential before the webauthn gem sees it. Mobile controllers are exempt from `ApiParamGuard`, so this check stands in for it: string `type`/`id`/`rawId`, an object `response` with string `clientDataJSON`/`authenticatorData`/`signature`, optional string `userHandle`, at most 16 KB, JSON nesting ≤ 8. Anything else is **400 `credential_invalid`**. Content that does not decode or verify (bad base64url, clientDataJSON not JSON, authenticatorData not CBOR, signature not DER) is caught in `Mobile::Enrollment.sign_in_passkey!` (`app/services/mobile/enrollment.rb:65`) and answered as **401 `passkey_unknown`** (audited `mobile.passkey_failed`). Both use the standard `{error:{type,code,message,request_id}}` shape. | `W12RedteamFixesTest#test_passkey_sign-in_fuzz:_malformed_credential_json_never_gives_a_5xx,_always_the_API_error_shape`: 37 fixed shapes plus 20 random byte flips (seeded, `SEED=`), each sent as a string and as a raw JSON value. A real assertion still signs in (control). |
| 2 | Refresh-token reuse inside `RACE_GRACE` answered 409 and revoked nothing. It was not documented, and the window had no bound. | **Decision** (PROTOCOL §3 "Refresh race vs. theft"): keep the OAuth reuse interval only for the phone's own race. That means the same device key signature, a fresh nonce, less than 2 s, and the winner's successor still unused. It answers 409 `refresh_conflict`, audited `mobile.refresh_race`, at most `RACE_MAX_LOSERS` = 2 times per token (atomic one-shot slots in `mobile_nonces`; `app/services/mobile/token_service.rb:82`, `:108`). A third in-grace presentation, reuse after the grace, reuse after the successor was used, or use by another device revokes the device + family. So does a **live refresh token sent with an unknown `QP-Device` or a foreign signature**: `TokenService.leaked!` (`:117`), called from `TokensController#revoke_leaked_refresh_token!` (`app/controllers/api/v1/mobile/tokens_controller.rb:9`, `:32`). Timestamp skew and byte-identical retries (`nonce_replayed`) never revoke, so a phone with a wrong clock is not locked out. Client: on 409 the app rotates the successor the winner stored and never presents the old token again (`rotateWithRaceRetry`, `mobile/src/api/refreshRace.ts`, used by `src/state/session.ts`). | `W12RedteamFixesTest`: "race grace: the device's own parallel refresh is a 409 that locks nobody out; the app then rotates the successor", "race grace is bounded: a third presentation … revokes", "race grace never covers a replay once the successor was used, nor after the grace", "a live refresh token presented without its device's signature (copied off the phone) revokes the device", "clock skew and a transport retry of the same bytes do NOT count as a leak". The real-thread race `W12RefreshRaceTest` still passes. Jest: `mobile/__tests__/refresh_race.test.ts` (3). |
| 3 | Mobile money-out passed no `BehaviourRisk` context. The web's bot/behaviour/anomaly score (block ≥ 75, step-up ≥ 40) never ran for the app. | `Mobile::MoneyOutRisk` (`app/services/mobile/money_out_risk.rb`): the device stands in for the browser session. Enrolled < 24 h ago gives `new_device`/`new_device_new_payee`; risk `medium` gives `risky_login`. `BaseController#risk_context` (`app/controllers/api/v1/mobile/base_controller.rb:100`; `step_up_passed` = a valid presence signature over this request) goes into transfers (`transfers_controller.rb:21`), paying a request (`requests_controller.rb:24` → `RequestsService.pay!(context:)`, which returns the refusal out of its savepoint so the RiskAlert commits) and QR pay to a shop (`qr_controller.rb:32`: new `BehaviourRisk.score_merchant` + `RiskEngine.assess_merchant_payment` under a per-payer `pg_advisory_xact_lock`, so the velocity reads are not check-then-act). `BaseController#risk_answer` (`:107`) maps a step-up to **403 `presence_required`**, returned as `Idempotency::NOT_STORED` (`app/services/idempotency.rb:50`): the key is released, so the app's retry with the SAME key + `QP-Presence-Signature` runs. A block becomes **403 `risk_blocked`** (final and stored; RiskAlert + case; the reasons never reach the app). Order unchanged: `money_out_guard!` → `idempotent(...)` → the score inside the service. | `W12RedteamFixesTest`: "mobile transfer: new phone + new payee needs a step-up, answered by the presence signature with the SAME key", "… a known payee with the usual amount is not challenged", "… a cash-out pattern scoring >= 75 is blocked with 403 risk_blocked, an alert and a case", "paying a request from the app is scored too", "QR payment to a shop is scored …", "order kept: money_out_guard! answers before idempotent(...) and the behaviour score". `W12MobileBehaviourRiskTest`: "hot path: a mobile payment to a KNOWN person costs ONE query", "… to a KNOWN shop costs ONE query", "the device stands in for the session …", "the app sends no client hints and is not penalised", "Idempotency: a NOT_STORED answer …". The W8 `bots_behaviour_test` (incl. its one-query test) is unchanged and passes. |

Live e2e (`mobile/e2e/api-e2e.ts`, evidence `docs/evidence/W12-api-e2e.txt`) gained 4 steps for these fixes: in-grace 409, the loser rotates and stays signed in, a copied token revokes, and a behaviour step-up answered by presence with the same key. Result: **29/29**.

Verification of the fixes (2026-12-22, image rebuilt, web + jobs redeployed via `bin/dlock`):
full ci **452 runs, 6393 assertions, 0 failures, 0 errors, 0 skips, Brakeman 0** (`docs/evidence/W12-redteam-fixes-ci.txt`);
LedgerVerifier test + live **17/17 green each** (`docs/evidence/W12-verifier-final.txt`); `bin/redteam authz` 21 PASS and
`bin/redteam bots` 28 PASS (invariants OK); `bin/security-scan` PASS (`docs/evidence/W8-security-scan-final.txt`); Jest 27/27, `tsc` 0.
`bin/perf-check` did **not** pass during a 90-minute window. The owner's renders kept the host at load 5-27. The best warm runs were 297 rps, 0 dropped, p50 71 ms, p95 431 ms (gate 56 ms). Postgres sampling and an old-vs-new A/B of `BehaviourRisk.score` show this is host CPU starvation, not a regression (`docs/evidence/W12-perf-check-attempts.txt`). Re-run it on a quiet host.

### Follow-up: the same score on the web (2026-12-22)

Finding 3 had a web twin: paying a payment request on the WEB site (`PaymentRequestsController#pay`) called
`RequestsService.pay!` with no behaviour context, so the score the app now gets did not run there, and the page
also had no step-up above the threshold and no `run_once`. A sweep of every money-out path found more of the same
(quick pay `/to/:handle`, the static shop QR `/m/:id`, Raast, withdrawals, cross-currency sends to a person,
setting up a standing order). All are scored now through one helper, `ApplicationController#money_out_context`
(`app/controllers/application_controller.rb:44`): a step-up maps to the web step-up flow (`step_up_ok?` above the
threshold; below it the form comes back with `step_up=1` and a passkey grant or TOTP approves THIS amount + payee),
and a block is the standard "Blocked by risk check" alert with a RiskAlert + case that commits (`money_out_alert`, `:59`).

- `PaymentRequestsController#pay` (`app/controllers/payment_requests_controller.rb:23`): `money_out_context` (`:26`),
  `run_once` (`:28`), `RequestsService.pay!(context:)` (`:29`); the pay button is now a form with the `webauthn` +
  `behaviour` controllers (`app/views/payment_requests/show.html.erb`). Split-bill shares are requests, so they follow.
- Known payees keep the hot path: `BehaviourRisk.score` is unchanged (ONE query; the integration test counts it
  inside the real request). Bank payees get `BehaviourRisk.score_bank` (`app/services/behaviour_risk.rb:145`, one
  query for a known payee); one payer's scored decisions without a wallet lock use `BehaviourRisk.serialize!` (`:168`,
  the same advisory lock as `Mobile::MoneyOutRisk`).
- The full table of scored and deliberately unscored paths (with why) is in `docs/upgrade/W8-redteam.md`,
  "Money-out paths and the behaviour score".

Tests: `test/integration/w8_web_money_out_risk_test.rb` (16): "web request pay: a KNOWN payee is not challenged, and
the score costs ONE query", "… a NEW payee from a new browser is stepped up; the 2FA code approves it", "… a score of
75 or more is blocked with the standard alert, an alert and a case", "… the RiskAlert commits even though the payment
is refused (returned out of the savepoint)", "… above the threshold still needs the passkey / 2FA step-up",
"split-bill share: …", plus quick pay, shop QR, Raast, withdrawal, standing order and cross-currency cases.

Verification (image rebuilt, web + jobs redeployed via `bin/dlock`): full ci **468 runs, 6485 assertions, 0 failures,
0 errors, 0 skips, Brakeman 0** (`docs/evidence/W8-web-money-out-ci.txt`); LedgerVerifier test + live **17/17 green
each** (`docs/evidence/W8-web-money-out-verifier.txt`); `bin/redteam bots` **28 PASS** (oracle OK, invariants OK, benign false positives 0.0 %). `bin/perf-check` is still
open: no quiet host (best run p95 431 ms vs the 56 ms gate at load 6-15, Postgres without lock waits; see above).
