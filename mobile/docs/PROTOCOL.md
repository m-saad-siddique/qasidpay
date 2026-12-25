# QasidPay mobile protocol (W12) — the contract between the app and the backend

Single source of truth for `mobile/src/security/*`, `mobile/src/api/*`, the native modules
(`mobile/src/native/NativeQasidSecurity.ts`) and the Rails side (`app/controllers/api/v1/mobile/*`,
`app/services/mobile/*`). Change it here first.

## 1. Keys on the device

| alias | algorithm | protection | used for |
|---|---|---|---|
| `qp_device_v1` | EC P-256, SIGN | Android Keystore (StrongBox if present, else TEE) / iOS Secure Enclave, **non-exportable**, no user auth | `QP-Signature` on every request |
| `qp_presence_v1` | EC P-256, SIGN | same + **user presence for every use**: Android `setUserAuthenticationRequired(true)` + `setUserAuthenticationParameters(0, BIOMETRIC_STRONG)` + `setInvalidatedByBiometricEnrollment(true)`; iOS `SecAccessControl(.privateKeyUsage, .biometryCurrentSet)` | `QP-Presence-Signature` (step-up) |
| `qp_unlock_v1` | AES-256-GCM | Android Keystore, auth per use (BIOMETRIC_STRONG or DEVICE_CREDENTIAL); iOS: Keychain item with `.biometryCurrentSet` + `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` | encrypts the refresh token at rest (unlock is **cryptographic**: no biometric = no refresh token) |
| `qp_store_v1` | AES-256-GCM | Android Keystore, no auth; iOS Keychain `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | other small secure prefs (device id, theme, mode) |

Nothing secret is ever written to AsyncStorage / UserDefaults / plain SharedPreferences (the app does not
even depend on AsyncStorage). Keys are generated **during enrollment** with the server challenge as the
Android key-attestation challenge.

Public keys travel as **base64 (standard, padded) of the X.509 SubjectPublicKeyInfo DER**.
iOS exports the raw X9.63 point (`04||X||Y`, 65 bytes); the native module wraps it into SPKI by prefixing
the fixed 26-byte P-256 SPKI header `3059301306072a8648ce3d020106082a8648ce3d030107034200`.

Signatures are **ECDSA P-256 / SHA-256, ASN.1 DER**, sent **base64url without padding**
(Android `Signature("SHA256withECDSA")`, iOS `.ecdsaSignatureMessageX962SHA256` — both produce DER).

## 2. Request signing (QP-SIG-1) — proof of possession on every API call

Inspired by DPoP (RFC 9449: `ath` = hash of the access token, `jti` nonce, `iat`) and HTTP Message
Signatures (RFC 9421: method + path + content digest), simplified to one canonical string:

```
QP-SIG-1
<METHOD upper-case>
<path + "?" + query exactly as sent, e.g. /api/v1/mobile/activity?limit=20>
<lower-hex SHA-256 of the raw request body bytes ("" -> e3b0c442...b855)>
<timestamp: unix seconds, decimal>
<nonce: base64url, 22-64 chars [A-Za-z0-9_-]>
<device id: mdev_...>
<ath: lower-hex SHA-256 of the access token string, or "-" when the request has no access token>
```
Lines joined with `\n` (no trailing newline). UTF-8.

Headers:

| header | value |
|---|---|
| `Authorization` | `Bearer <access token>` (absent on `/token/refresh`) |
| `QP-Device` | `mdev_...` |
| `QP-Timestamp` | unix seconds |
| `QP-Nonce` | nonce from the canonical string |
| `QP-Signature` | base64url(DER) by `qp_device_v1` over the canonical string |
| `QP-Presence-Signature` | optional: base64url(DER) by `qp_presence_v1` over the same canonical string with the first line `QP-PRESENCE-1` |
| `QasidPay-Version` | `2026-12-19` |
| `QP-Mode` | `live` (default) or `test` (sandbox book) |
| `Idempotency-Key` | required on every money-moving POST (UUID v4) |

Server checks, in this order (first failure answers):
1. device exists and is `active` → else 401 `device_unknown` / `device_revoked`
2. `|now - timestamp| <= 60 s` → else 401 `timestamp_skew` (response header `QP-Server-Time: <unix>`; the client
   stores the offset and retries once)
3. signature verifies with the stored device public key → else 401 `signature_invalid`
4. nonce is new for this device (`INSERT … ON CONFLICT DO NOTHING` into `mobile_nonces`, kept 5 min) → else 401 `nonce_replayed`
5. access token valid, not expired, belongs to this device and to the device's **current token family**, and
   `ath` matches → else 401 `token_expired` / `token_invalid`
6. endpoint-specific presence rule (below) → else 403 `presence_required` / `presence_invalid`

Because the body hash is signed, the presence signature over a transfer **binds amount + payee** to the
biometric approval (PSD2 RTS art. 5 "dynamic linking"): what the user approved is exactly what executes.

### Presence (step-up) rules
* money-out above `step_up_threshold_minor` (Rs 10,000 = 1_000_000 paisa): transfers, QR pay, paying a request
* always: card reveal, card unfreeze, raising a card limit, revoking another device, KYC submission
* every money-out while the device risk level is `medium`
* **behaviour step-up** (W8 `BehaviourRisk`, the same score and thresholds as the web: block ≥ 75, step-up ≥ 40):
  every money-out (transfers, paying a request, QR pay to a person or a shop) is scored on the server under
  the payer's lock. The phone stands in for the browser session: enrolled < 24 h ago → `new_device`
  (+ `new_device_new_payee`), device risk `medium` → `risky_login`; the app sends no client hints and is not
  penalised for that. Score 40–74 → **403 `presence_required`** even below Rs 10,000, and that answer is
  **not stored** under the Idempotency-Key: retry the SAME key + body with `QP-Presence-Signature` (a valid
  one = step-up passed). Score ≥ 75 → **403 `risk_blocked`** (final, stored for the key; RiskAlert + ops
  case; the reasons are never sent to the app). Order: `money_out_guard!` (device risk, cool-off, presence)
  → `idempotent(...)` → the score inside the service.

## 3. Tokens

* **Access token**: opaque string `qpat_…` (signed, 5 min TTL) bound to the device and its token family.
  Stolen alone it is useless: every request also needs a fresh signature from the hardware key.
* **Refresh token**: `qprt_` + 32 random bytes (base64url), stored server-side only as SHA-256. TTL 30 days
  sliding, absolute 90 days (then the user signs in again). **Rotated on every use**; the old one is marked
  used with an atomic conditional UPDATE. Presenting a refresh token that was already used = **reuse
  detected**: the whole family is revoked, the device is revoked, a `security` notification + audit entry +
  RiskAlert (`refresh_token_reuse`, high) are created, answer 401 `refresh_token_reused`.
  `/token/refresh` must itself be signed by the device key (ath = `-`), so a refresh token copied off the
  device cannot be used elsewhere either.
* The app keeps the refresh token encrypted under `qp_store_v1` (hardware Keystore/Keychain, non-exportable,
  excluded from backup) and the access token only in memory. **Auto-lock is server-enforced**: a refresh token
  that has been idle for more than 10 minutes (`TokenService::UNLOCK_AFTER`) is only redeemed with a
  `QP-Presence-Signature` (403 `presence_required` otherwise, nothing consumed). App unlock is therefore a
  biometric `CryptoObject` signature the server verifies, not a local boolean. The idle rule never runs before
  reuse detection for tokens that are used or presented by another device.

### Refresh race vs. theft (decision, W8 red-team finding)

The OAuth "reuse interval" (RFC 9700 §4.14.2; Okta/Auth0 grace periods) exists so a client's own parallel
refreshes do not sign it out. Here it is kept, but narrowed to the one case that cannot be a thief:

| Presentation of a refresh token | Answer | Revokes device + family |
|---|---|---|
| unused, signed by its own device key | 200, new pair | no |
| used < `RACE_GRACE` (2 s) ago, same device signature + fresh nonce, the winner's successor still unused, at most `RACE_MAX_LOSERS` (2) times per token | 409 `refresh_conflict`, audited `mobile.refresh_race` | **no** |
| the 3rd+ in-grace presentation | 401 `refresh_token_reused` | **yes** |
| used, after the grace, or after the successor was used | 401 `refresh_token_reused` | **yes** |
| signed by another enrolled device (of any user) | 401 `refresh_token_reused` | **yes** (both, if same user) |
| a live token with an unknown `QP-Device` or a signature by another key (copied off the phone) | the same 401 `device_unknown` / `signature_invalid` | **yes** |
| a live token with timestamp skew, or a byte-identical retry (`nonce_replayed`) | 401 as usual | no (a phone with a wrong clock, a transport retry) |

Why the 409 is safe: only the hardware-bound device key can produce the signature, and the nonce is fresh,
so an in-grace reuse is the phone itself; the loser budget stops a hooked app from using the window as an
unlimited oracle. Why it does not lock the user out: the loser does not present the old token again. The
app (`rotateWithRaceRetry`, `mobile/src/api/refreshRace.ts`) waits briefly, reads the successor the winner
stored in the secure store, and rotates THAT one. If none appears, the user unlocks again; the old token is
never retried. Tests: `test/integration/w12_redteam_fixes_test.rb` ("race grace: …", "a live refresh token
presented without its device's signature …", "clock skew and a transport retry …"),
`mobile/__tests__/refresh_race.test.ts`.

## 4. Enrollment (new device)

1. `POST /api/v1/mobile/auth/password` `{email, password, otp?}` or the passkey pair
   `POST /api/v1/mobile/auth/passkey/options` → `{request_json, passkey_state}` then
   `POST /api/v1/mobile/auth/passkey` `{passkey_state, credential_json}`.
   Answer 200 `{enrollment_token, challenge, expires_in: 300, user: {first_name}}`.
   A user with TOTP must send `otp` (401 `otp_required` otherwise): **a new device needs a second factor**.
   A passkey assertion is itself phishing-resistant MFA.
2. App generates `qp_device_v1` + `qp_presence_v1` with `challenge` as the attestation challenge, asks Play
   Integrity / App Attest for a token bound to `requestHash = sha256hex("enroll|" + challenge)`, collects
   integrity signals, and signs the enrollment proof:
   `proof = sign_device("QP-ENROLL-1\n" + challenge + "\n" + sha256hex(device_public_key))`,
   `presence_proof = sign_presence("QP-ENROLL-1\n" + challenge + "\n" + sha256hex(presence_public_key))` (one biometric prompt).
3. `POST /api/v1/mobile/devices`:
   ```json
   {"enrollment_token":"…","platform":"android","model":"Pixel 8","os_version":"15","app_version":"1.0.0",
    "device_public_key":"<b64 SPKI>","presence_public_key":"<b64 SPKI>",
    "key_attestation":{"device":["<b64 DER cert>",…],"presence":[…]},
    "integrity":{"provider":"play_integrity|app_attest|sandbox","token":"…","key_id":"(ios)"},
    "signals":{…§6…}, "proof":"…", "presence_proof":"…",
    "push":{"provider":"fcm|apns|sandbox","token":"…"}}
   ```
   → 201 `{device:{id,label,status,security_level,attestation_verdict,risk_level,cooling_off_until},
   access_token, access_expires_in, refresh_token, refresh_expires_in}`.
   The enrollment token and challenge are single use. Every other device of the user and the web bell get a
   "New device signed in" notification; audit `mobile.device_enrolled`.
   **Cool-off**: if the user had no strong factor (no TOTP, no passkey), money-out from the new device is
   capped at the step-up threshold for 24 h (403 `new_device_cooling_off`).

## 5. Attestation verdicts (server, `Mobile::Attestation`)

* Android **key attestation**: the cert chain is verified up to a Google hardware attestation root; the
  KeyDescription extension (OID 1.3.6.1.4.1.11129.2.1.17) must carry our challenge, purpose SIGN, origin
  GENERATED, attestationSecurityLevel TEE/StrongBox, `attestationApplicationId` = our package + signing cert
  digest, `rootOfTrust.verifiedBootState` = VERIFIED, `deviceLocked` = true. A software/emulator root gives
  `security_level: software`.
* **Play Integrity** (standard request): token decoded by Google (`decodeIntegrityToken`, service account)
  — `requestHash`, `appRecognitionVerdict = PLAY_RECOGNIZED`, `deviceRecognitionVerdict ⊇ MEETS_DEVICE_INTEGRITY`
  (`MEETS_STRONG_INTEGRITY` for high limits), `appLicensingVerdict`.
* **App Attest** (iOS): CBOR attestation object, x5c chain to Apple's App Attest root, nonce =
  SHA-256(authData ‖ clientDataHash) in extension 1.2.840.113635.100.8.2, rpIdHash = SHA-256(teamId.bundleId),
  counter 0, aaguid `appattest` (prod) / `appattestdevelop`; later assertions use the counter.
* **Sandbox verifier** (`MOBILE_ATTESTATION=sandbox`, the default here — no Google/Apple keys exist locally):
  `provider: "sandbox"` tokens are base64url JSON `{"request_hash","package","signature_sha256","nonce","ts"}`
  signed by the device key; verdict is deterministic from the signals (rooted/hooked → fails device
  integrity). Real tokens are still decoded by the real code path when credentials are configured.

Verdict → `attestation_verdict`: `strong | device | basic | failed | unverified`.

## 6. Integrity signals (client → server, risk input only)

```json
{"rooted":false,"emulator":true,"debugger":false,"debuggable":false,"hooked":false,"frida":false,
 "adb_enabled":true,"dev_options":true,"installer":"com.android.vending|null","signature_sha256":"…",
 "os_version":"15","security_patch":"2026-11-01","model":"sdk_gphone64_arm64","details":["…"]}
```
The client is never trusted alone: signals can only **raise** risk. `Mobile::RiskPolicy` combines them with
the server verdict: `high` (hooked/frida, or rooted + attestation failed) → money-out refused (403
`risk_blocked`) + RiskAlert `mobile_integrity`; `medium` (rooted, debugger, unverified attestation,
emulator outside the sandbox) → presence on every money-out; else `low`.

## 7. Endpoints (all JSON, error envelope `{error:{type,code,message,request_id}}`)

Unsigned: `GET /api/v1/mobile/config`, `POST …/auth/password`, `POST …/auth/passkey/options`,
`POST …/auth/passkey`, `POST …/devices` (enroll; authenticated by enrollment token + proofs).

Signed (device key; bearer except refresh):

| method | path | notes |
|---|---|---|
| POST | `/api/v1/mobile/token/refresh` | `{refresh_token}` → new pair (rotation + reuse detection) |
| POST | `/api/v1/mobile/token/revoke` | sign out = revoke this device (keys deleted on the client) |
| GET | `/api/v1/mobile/devices` | `{data:[{id,label,platform,model,status,security_level,attestation_verdict,risk_level,created,last_seen,current}]}` |
| DELETE | `/api/v1/mobile/devices/:id` | revoke; another device needs presence |
| POST | `/api/v1/mobile/devices/attest` | `{integrity,signals}` re-attestation (`requestHash = sha256hex("attest|" + nonce)`) → `{attestation_verdict,risk_level}` |
| POST | `/api/v1/mobile/signals` | `{signals}` → `{risk_level}` |
| POST | `/api/v1/mobile/push` | `{provider, token}` |
| GET | `/api/v1/mobile/push/inbox?after=<id>` | sandbox push channel → `{data:[{id,notification_id,kind,title,body,created}]}` |
| GET | `/api/v1/mobile/home` | ETag; `{user,mode,balances[],activity[],people[],unread_notifications,cards[],limits,step_up_threshold_minor,device}` |
| GET | `/api/v1/mobile/activity` | `?limit&starting_after` keyset list of ActivityItem |
| GET | `/api/v1/mobile/people/lookup?q=` | `{handle,name,initials}`; throttled |
| POST | `/api/v1/mobile/transfers` | money: `{to, amount_minor, note}` |
| POST | `/api/v1/mobile/qr/resolve` | `{payload}` → `{type:"user"|"merchant"|"request", …}` |
| POST | `/api/v1/mobile/qr/pay` | money: `{merchant_id, amount_minor}` |
| GET | `/api/v1/mobile/receive` | `?amount_minor&note` → `{payload, handle, name}` |
| GET/POST | `/api/v1/mobile/requests` | list `{incoming,outgoing}` / create `{amount_minor, from?, note}` |
| POST | `/api/v1/mobile/requests/:token/pay` · `/decline` | pay = money |
| GET | `/api/v1/mobile/cards` | list |
| POST | `/api/v1/mobile/cards/:id/reveal` | presence always; `Cache-Control: no-store`; `{pan,exp_month,exp_year,cvv,cvv_expires_at}` |
| POST | `/api/v1/mobile/cards/:id/freeze` · `/unfreeze` | unfreeze = presence |
| PATCH | `/api/v1/mobile/cards/:id` | `{daily_limit_minor, online_enabled, atm_enabled, contactless_enabled}`; raising the limit = presence |
| GET | `/api/v1/mobile/notifications` | ETag; `POST …/notifications/read_all` |
| GET | `/api/v1/mobile/statements?month=YYYY-MM` | summary + rows; `GET …/statements/pdf?month=` PDF |
| GET | `/api/v1/mobile/kyc` | `{tier, application, liveness:{session, challenges[]}}` |
| POST | `/api/v1/mobile/kyc` | presence; `{identity:{…}, liveness_session, biometrics:{selfie_jpeg_b64, document_front_jpeg_b64, document_back_jpeg_b64, liveness:{passed[],score,detector,face_count}}}` |

ActivityItem: `{id, kind, title, subtitle, amount_minor (signed: + in, - out), currency, status, created}`.
Money is always integer minor units; the app never computes balances (server-confirmed only).

## 8. Sandbox NADRA BVS (banksim `POST /v1/nadra/bvs`)

Request `{cnic, selfie_sha256, selfie_bytes, document_sha256, liveness:{required[], passed[], score}}` →
`{ref, found, verdict: verified|face_mismatch|liveness_failed|not_found, match_score, liveness}`.
Deterministic: CNIC ending `9999` → not_found, ending `8888` → face_mismatch, a required challenge not
passed or `score < 0.7` → liveness_failed, else verified with score 90–99.

## 9. Backend implementation notes (binding details, W12 backend)

* **Android attestation challenge** = the base64url-**decoded** server `challenge` (32 bytes) passed to
  `setAttestationChallenge`; the UTF-8 text of the challenge is also accepted.
* **App Attest** (as the iOS module sends it): `integrity.token` = `"attestation." + b64url(CBOR attestation object)`
  at enrollment, `"assertion." + b64url(CBOR {signature, authenticatorData})` on later `/devices/attest` calls;
  `integrity.key_id` = base64 key id. `clientDataHash = SHA-256(UTF-8 bytes of the hex requestHash)`. Assertions are
  verified with the key from the enrollment attestation, and the counter must grow. Server app id:
  `MOBILE_IOS_APP_ID` (`<TEAMID>.app.qasidpay.sandbox`).
* **Sandbox integrity token** (exact): `b64url(JSON) + "." + b64url(DER ECDSA signature by qp_device_v1 over the
  ASCII text b64url(JSON))`, JSON must contain `request_hash` (hex), `package` (`app.qasidpay.sandbox`) and `ts` (unix s, ±300 s); other fields
  (`v`, `platform`, `signature_sha256`, `nonce`) are allowed and ignored. Verdict: hooked/frida → `failed`, rooted → `basic`, else `device` (never `strong`).
  `requestHash` = `sha256hex("enroll|" + challenge)` at enrollment, `sha256hex("attest|" + QP-Nonce)` on `/devices/attest`.
* **Refresh race**: the same device presenting a refresh token that it used < 2 s ago (successor still unused)
  gets 409 `refresh_conflict` at most twice per token (no revocation; rotate the winner's successor, never the
  old token). A third time, later reuse, reuse after the successor was used, reuse from another device, or a live
  token sent without its device's valid signature = 401 + revocation. Full table: §3 "Refresh race vs. theft".
* **Passkey sign-in** `credential_json`: the PublicKeyCredential JSON (string or object) with string `type`, `id`,
  `rawId` and an object `response` with string `clientDataJSON`, `authenticatorData`, `signature` (optional
  string `userHandle`), at most 16 KB. Any other shape = 400 `credential_invalid`; content that does not
  decode or verify = 401 `passkey_unknown`. Never a 5xx.
* Extra error codes: `otp_invalid`, `invalid_credentials`, `account_locked` (423), `account_closed`,
  `enrollment_invalid`, `proof_invalid`, `invalid_key`, `key_reused` (409), `attestation_failed`,
  `refresh_token_expired`, `refresh_token_invalid`, `not_found`, `unknown_qr`, `own_qr`, `request_closed`,
  `kyc_invalid`, `transfer_error` codes from `TransfersService` (`insufficient_funds` = 402, `limit_daily`, ...).
* Ids: card `card_<n>`, activity item id = posting id (use as `starting_after`), request id = its token.
* Caching: every mobile answer is `Cache-Control: no-store` except `home` / `notifications` (`no-cache, private`
  + `ETag`; send `If-None-Match`, 304 when unchanged).
* `GET /kyc` → `{tier, application, liveness:{session, challenges[3], expires_in}}`; liveness session is single use,
  bound to user + device, 10 min. Images ≤ 2 MB selfie / 3 MB CNIC, JPEG only; hashed, never stored.
* `GET /statements` → `{month, opening_minor, money_in_minor, money_out_minor, closing_minor, count, currency,
  rows:[{id,date,description,amount_minor,balance_minor}], truncated, pdf_path}`.
* `POST /qr/resolve` user answer also carries `signed_amount` (the `a` token) when the QR fixed an amount.
* Throttles (Rack::Attack): 20 req/s + 600/min per `QP-Device`; sign-in 20/min per IP + 5/min per email;
  people lookup 30/min; KYC 5/h per device. Push: sandbox inbox rows only for notifications created after the
  device enrolled; real FCM/APNs payloads are `{notification_id, title:"QasidPay", body:"You have a new notification"}`.
