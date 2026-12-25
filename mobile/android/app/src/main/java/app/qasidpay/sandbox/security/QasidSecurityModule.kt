package app.qasidpay.sandbox.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import android.view.WindowManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import app.qasidpay.sandbox.camera.CameraScreen
import app.qasidpay.sandbox.camera.DocumentActivity
import app.qasidpay.sandbox.camera.LivenessActivity
import app.qasidpay.sandbox.camera.QrScanActivity
import app.qasidpay.sandbox.camera.ResultBus
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReadableArray
import com.facebook.react.bridge.WritableMap
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.Executors

/**
 * QasidSecurity Turbo Native Module (spec: mobile/src/native/NativeQasidSecurity.ts, wire formats:
 * mobile/docs/PROTOCOL.md). Promise rejection codes the JS side can rely on:
 *   presence_cancelled  - user dismissed the biometric prompt (also for secureGet with requireAuth)
 *   key_invalidated     - biometrics changed / key gone: the device must enroll again
 *   no_key              - generateKeys was never called (or keys were deleted)
 *   no_activity         - no foreground activity to show a prompt/screen on
 *   biometric_error_<n> - BiometricPrompt error code n (lockout, no hardware ...)
 *   camera_permission_denied / camera_unavailable
 *   passkey_cancelled / passkey_error:<Exception>
 *   error               - anything else (message has the exception class only - never secrets)
 * Heavy work runs on one background executor; prompts and windows on the UI thread.
 */
class QasidSecurityModule(private val ctx: ReactApplicationContext) : NativeQasidSecuritySpec(ctx) {
  companion object { const val NAME = "QasidSecurity" }

  private val io = Executors.newSingleThreadExecutor()
  private val keys by lazy { KeyManager(ctx) }
  private val store by lazy { SecureStore(ctx) }
  private val signals by lazy { IntegritySignals(ctx) }
  private val integrity by lazy { IntegrityTokens(ctx, keys, signals) }
  private val passkeys by lazy { Passkeys { ctx.currentActivity } }
  private val main = Handler(Looper.getMainLooper())

  override fun getName() = NAME

  private fun bg(promise: Promise, block: () -> Unit) = io.execute {
    try { block() } catch (e: Throwable) { reject(promise, e) }
  }

  private fun reject(p: Promise, e: Throwable) {
    val code = when (e) {
      is BiometricGate.Cancelled -> "presence_cancelled"
      is BiometricGate.Failed -> e.message ?: "biometric_error"
      is KeyPermanentlyInvalidatedException -> "key_invalidated"
      is UserNotAuthenticatedException -> "presence_required"
      is Passkeys.Cancelled -> "passkey_cancelled"
      is IllegalStateException -> if (e.message == "no_key" || e.message == "no_activity") e.message!! else "error"
      else -> e.message?.takeIf { it.startsWith("passkey_error") || it.startsWith("camera_") } ?: "error"
    }
    p.reject(code, if (code == "error") e.javaClass.simpleName else code)
  }

  private fun fragmentActivity(): FragmentActivity =
    ctx.currentActivity as? FragmentActivity ?: throw IllegalStateException("no_activity")

  // ---------------- keys ----------------
  override fun getKeyInfo(promise: Promise) = bg(promise) {
    val m = Arguments.createMap()
    m.putBoolean("hasDeviceKey", keys.hasKey(KeyManager.DEVICE_ALIAS))
    m.putBoolean("hasPresenceKey", keys.hasKey(KeyManager.PRESENCE_ALIAS))
    m.putString("securityLevel", if (keys.hasKey(KeyManager.DEVICE_ALIAS)) keys.securityLevel(KeyManager.DEVICE_ALIAS) else "none")
    promise.resolve(m)
  }

  /** PROTOCOL §9: the attestation challenge is the base64url-DECODED server challenge. */
  override fun generateKeys(attestationChallengeB64: String, promise: Promise) = bg(promise) {
    val challenge = try {
      Encoding.b64urlDecode(attestationChallengeB64.replace('+', '-').replace('/', '_').trimEnd('='))
    } catch (e: IllegalArgumentException) {
      attestationChallengeB64.toByteArray(Charsets.UTF_8)
    }
    val (device, presence) = keys.generate(challenge)
    val m = Arguments.createMap()
    m.putString("devicePublicKey", device.spkiB64)
    m.putString("presencePublicKey", presence.spkiB64)
    m.putArray("deviceAttestation", Arguments.fromList(device.chainB64))
    m.putArray("presenceAttestation", Arguments.fromList(presence.chainB64))
    m.putString("securityLevel", device.securityLevel)
    promise.resolve(m)
  }

  override fun deleteKeys(promise: Promise) = bg(promise) { keys.deleteAll(); promise.resolve(null) }

  override fun signDevice(payload: String, promise: Promise) = bg(promise) { promise.resolve(keys.signDevice(payload)) }

  override fun signPresence(payload: String, title: String, subtitle: String, promise: Promise) = bg(promise) {
    val sig = keys.signatureFor(KeyManager.PRESENCE_ALIAS)
    BiometricGate.authenticate(fragmentActivity(), title, subtitle, BiometricPrompt.CryptoObject(sig), allowDeviceCredential = false) { r ->
      io.execute {
        try {
          val s = r.getOrThrow().signature ?: throw IllegalStateException("no_crypto_object")
          s.update(payload.toByteArray(Charsets.UTF_8))
          promise.resolve(Encoding.b64url(s.sign()))
        } catch (e: Throwable) { reject(promise, e) }
      }
    }
  }

  // ---------------- secure storage ----------------
  override fun secureSet(key: String, value: String, requireAuth: Boolean, promise: Promise) = bg(promise) {
    if (!requireAuth) { store.putPlain(key, value); promise.resolve(null); return@bg }
    val cipher = store.encryptCipher(true)
    BiometricGate.authenticate(fragmentActivity(), "Protect your sign-in", "Confirm it's you to keep QasidPay signed in on this phone",
      BiometricPrompt.CryptoObject(cipher), allowDeviceCredential = true) { r ->
      io.execute {
        try {
          store.finishPut(key, true, r.getOrThrow().cipher!!, value); promise.resolve(null)
        } catch (e: Throwable) { reject(promise, e) }
      }
    }
  }

  override fun secureGet(key: String, requireAuth: Boolean, promptTitle: String, promise: Promise) = bg(promise) {
    if (!requireAuth) { promise.resolve(store.getPlain(key)); return@bg }
    val pair = try { store.decryptCipher(key, true) } catch (e: KeyPermanentlyInvalidatedException) {
      store.delete(key); throw e
    } ?: run { promise.resolve(null); return@bg }
    BiometricGate.authenticate(fragmentActivity(), promptTitle, "Unlock QasidPay", BiometricPrompt.CryptoObject(pair.first), allowDeviceCredential = true) { r ->
      io.execute {
        try {
          promise.resolve(store.finishGet(key, true, r.getOrThrow().cipher!!, pair.second))
        } catch (e: Throwable) { reject(promise, e) }
      }
    }
  }

  override fun secureDelete(key: String, promise: Promise) = bg(promise) { store.delete(key); promise.resolve(null) }

  override fun secureWipe(promise: Promise) = bg(promise) { store.wipe(); keys.deleteAll(); promise.resolve(null) }

  // ---------------- helpers ----------------
  override fun randomBytesB64Url(length: Double, promise: Promise) = bg(promise) {
    val n = length.toInt().coerceIn(1, 1024)
    promise.resolve(Encoding.b64url(ByteArray(n).also { SecureRandom().nextBytes(it) }))
  }

  override fun biometricStatus(promise: Promise) = bg(promise) {
    val (available, enrolled, type) = BiometricGate.status(ctx)
    promise.resolve(Arguments.createMap().apply { putBoolean("available", available); putBoolean("enrolled", enrolled); putString("type", type) })
  }

  override fun collectSignals(promise: Promise) = bg(promise) {
    val s = signals.collect()
    val m = Arguments.createMap()
    m.putBoolean("rooted", s.rooted); m.putBoolean("emulator", s.emulator); m.putBoolean("debugger", s.debugger)
    m.putBoolean("debuggable", s.debuggable); m.putBoolean("hooked", s.hooked); m.putBoolean("frida", s.frida)
    m.putBoolean("adbEnabled", s.adbEnabled); m.putBoolean("devOptions", s.devOptions)
    if (s.installer == null) m.putNull("installer") else m.putString("installer", s.installer)
    m.putString("signatureSha256", s.signatureSha256); m.putString("osVersion", s.osVersion)
    m.putString("securityPatch", s.securityPatch); m.putString("model", s.model)
    m.putArray("details", Arguments.fromList(s.details))
    promise.resolve(m)
  }

  override fun requestIntegrityToken(requestHashHex: String, cloudProjectNumber: String, promise: Promise) = bg(promise) {
    val t = integrity.request(requestHashHex, cloudProjectNumber)
    promise.resolve(Arguments.createMap().apply { putString("provider", t.provider); putString("token", t.token); putNull("keyId") })
  }

  override fun setSecureScreen(enabled: Boolean) {
    main.post {
      val a = ctx.currentActivity ?: return@post
      if (enabled) a.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) else a.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
      // the recents thumbnail stays disabled app-wide (MainActivity); never re-enable it here
      if (Build.VERSION.SDK_INT >= 33 && enabled) a.setRecentsScreenshotEnabled(false)
    }
  }

  override fun copySensitive(text: String, clearAfterMs: Double) {
    main.post {
      val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
      val clip = ClipData.newPlainText("QasidPay", text)
      if (Build.VERSION.SDK_INT >= 33) {
        clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
      }
      cm.setPrimaryClip(clip)
      val delay = clearAfterMs.toLong().coerceIn(5_000, 120_000)
      main.postDelayed({
        val current = cm.primaryClip
        // only clear if it is still OUR clip (never wipe something the user copied afterwards)
        if (current != null && current.itemCount > 0 && current.getItemAt(0).text?.toString() == text) {
          if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) cm.clearPrimaryClip() else cm.setPrimaryClip(ClipData.newPlainText("", ""))
        }
      }, delay)
    }
  }

  // ---------------- camera screens ----------------
  private fun launch(cls: Class<*>, promise: Promise, extras: (Intent) -> Unit, map: (Map<String, Any?>) -> Any?) {
    val act = ctx.currentActivity ?: return promise.reject("no_activity", "no_activity")
    val id = UUID.randomUUID().toString()
    ResultBus.register(id) { r ->
      r.fold(
        onSuccess = { m -> if (m["cancelled"] == true) promise.resolve(null) else promise.resolve(map(m)) },
        onFailure = { e -> promise.reject(e.message ?: "error", e.message ?: "error") },
      )
    }
    val i = Intent(act, cls).putExtra(CameraScreen.EXTRA_REQUEST, id)
    extras(i)
    main.post { act.startActivity(i) }
  }

  override fun scanQr(promise: Promise) = launch(QrScanActivity::class.java, promise, {}) { it["payload"] as String }

  override fun captureLiveness(challenges: ReadableArray, promise: Promise) {
    val list = (0 until challenges.size()).mapNotNull { challenges.getString(it) }.toTypedArray()
    launch(LivenessActivity::class.java, promise, { it.putExtra(LivenessActivity.EXTRA_CHALLENGES, list) }) { m ->
      @Suppress("UNCHECKED_CAST")
      Arguments.createMap().apply {
        putString("selfieJpegB64", m["selfieJpegB64"] as String)
        putArray("passed", Arguments.fromList(m["passed"] as List<String>))
        putDouble("score", (m["score"] as Number).toDouble())
        putInt("faceCount", (m["faceCount"] as Number).toInt())
        putString("detector", m["detector"] as String)
      }
    }
  }

  override fun captureDocument(side: String, promise: Promise) =
    launch(DocumentActivity::class.java, promise, { it.putExtra(DocumentActivity.EXTRA_SIDE, side) }) { it["jpegB64"] as String }

  // ---------------- notifications / passkeys ----------------
  override fun showLocalNotification(id: String, title: String, body: String) =
    LocalNotifications.show(ctx, ctx.currentActivity, id, title, body)

  /** FCM is not configured in the sandbox build (no google-services.json): null -> app uses the sandbox inbox. */
  override fun getPushToken(promise: Promise) {
    LocalNotifications.requestPermissionIfNeeded(ctx.currentActivity)
    promise.resolve(null as WritableMap?)
  }

  override fun passkeyGet(requestJson: String, promise: Promise) =
    passkeys.get(requestJson) { r -> r.fold({ promise.resolve(it) }, { reject(promise, it) }) }

  override fun passkeyCreate(requestJson: String, promise: Promise) =
    passkeys.create(requestJson) { r -> r.fold({ promise.resolve(it) }, { reject(promise, it) }) }

  override fun invalidate() { io.shutdown(); super.invalidate() }
}
