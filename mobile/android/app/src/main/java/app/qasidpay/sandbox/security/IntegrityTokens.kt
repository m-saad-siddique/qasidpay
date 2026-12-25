package app.qasidpay.sandbox.security

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager
import java.security.SecureRandom
import java.util.concurrent.TimeUnit

/**
 * App/device attestation token for the server (PROTOCOL §5).
 *  1. Play Integrity **Standard** API: prepareIntegrityToken(cloudProjectNumber) once (warms up the
 *     provider), then request(requestHash) per call. The token is opaque to us: only Google's
 *     decodeIntegrityToken on the server can read it, so a hooked app cannot forge a verdict.
 *  2. Fallback (no cloud project number, no Play services - emulator, de-Googled phone): the sandbox
 *     token, signed by the hardware device key. The server never gives it more than "device".
 */
class IntegrityTokens(private val context: Context, private val keys: KeyManager, private val signals: IntegritySignals) {
  data class Token(val provider: String, val token: String)

  @Volatile private var provider: StandardIntegrityManager.StandardIntegrityTokenProvider? = null
  @Volatile private var providerProject: Long = 0

  /** Blocking; call off the UI thread. */
  fun request(requestHashHex: String, cloudProjectNumber: String): Token {
    val project = cloudProjectNumber.trim().toLongOrNull()
    if (project != null && project > 0) {
      try {
        return Token("play_integrity", playIntegrity(project, requestHashHex))
      } catch (e: Exception) {
        // Play services missing/outdated, network, quota... fall through to the sandbox token.
      }
    }
    return Token("sandbox", sandbox(requestHashHex))
  }

  private fun playIntegrity(project: Long, requestHash: String): String {
    val mgr = IntegrityManagerFactory.createStandard(context)
    val p = provider?.takeIf { providerProject == project } ?: run {
      val prep = mgr.prepareIntegrityToken(
        StandardIntegrityManager.PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(project).build(),
      )
      val prov = com.google.android.gms.tasks.Tasks.await(prep, 20, TimeUnit.SECONDS)
      provider = prov; providerProject = project
      prov
    }
    val task = p.request(StandardIntegrityManager.StandardIntegrityTokenRequest.builder().setRequestHash(requestHash).build())
    return com.google.android.gms.tasks.Tasks.await(task, 20, TimeUnit.SECONDS).token()
  }

  fun sandbox(requestHashHex: String): String {
    val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
    val json = SandboxToken.payloadJson(
      requestHash = requestHashHex, pkg = context.packageName, signatureSha256 = signals.signingCertSha256(),
      nonce = Encoding.b64url(nonce), ts = System.currentTimeMillis() / 1000,
    )
    val input = SandboxToken.signingInput(json)
    return SandboxToken.token(input, keys.signDeviceRaw(input.toByteArray(Charsets.US_ASCII)))
  }
}
