package app.qasidpay.sandbox.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Hardware-backed signing keys (PROTOCOL §1). Private keys are created inside the Android Keystore
 * (StrongBox secure element when the phone has one, else the TEE) and are non-exportable: the app
 * process only ever holds a handle. Key attestation certificates prove that to the server.
 */
class KeyManager(private val context: Context) {
  companion object {
    const val DEVICE_ALIAS = "qp_device_v1"
    const val PRESENCE_ALIAS = "qp_presence_v1"
    private const val PROVIDER = "AndroidKeyStore"
  }

  private val ks: KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

  fun hasKey(alias: String): Boolean = ks.containsAlias(alias)

  private fun hasStrongBox(): Boolean =
    Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
      context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

  /** Generates both keys with the server challenge as attestation challenge. Replaces old keys. */
  fun generate(challenge: ByteArray): Pair<GeneratedKey, GeneratedKey> {
    deleteAll()
    val device = generateOne(DEVICE_ALIAS, challenge, presence = false)
    val presence = generateOne(PRESENCE_ALIAS, challenge, presence = true)
    return device to presence
  }

  data class GeneratedKey(val spkiB64: String, val chainB64: List<String>, val securityLevel: String)

  private fun generateOne(alias: String, challenge: ByteArray, presence: Boolean): GeneratedKey {
    fun spec(strongBox: Boolean): KeyGenParameterSpec {
      val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)
        .setAttestationChallenge(challenge)
      if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) b.setIsStrongBoxBacked(true)
      if (presence) {
        b.setUserAuthenticationRequired(true)
        b.setInvalidatedByBiometricEnrollment(true) // a newly enrolled fingerprint cannot approve payments
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
          b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG) // 0 = every single use
        } else {
          @Suppress("DEPRECATION")
          b.setUserAuthenticationValidityDurationSeconds(-1)
        }
      }
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) b.setUnlockedDeviceRequired(presence)
      return b.build()
    }

    val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
    val pair = if (hasStrongBox()) {
      try {
        gen.initialize(spec(true)); gen.generateKeyPair()
      } catch (e: StrongBoxUnavailableException) {
        gen.initialize(spec(false)); gen.generateKeyPair()
      }
    } else {
      gen.initialize(spec(false)); gen.generateKeyPair()
    }
    val chain = ks.getCertificateChain(alias)?.map { Encoding.b64(it.encoded) } ?: emptyList()
    return GeneratedKey(Encoding.b64(pair.public.encoded), chain, securityLevel(alias))
  }

  fun securityLevel(alias: String): String {
    val key = ks.getKey(alias, null) as? PrivateKey ?: return "none"
    return try {
      val info = KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        when (info.securityLevel) {
          KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
          KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
          KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
          else -> "tee"
        }
      } else {
        @Suppress("DEPRECATION")
        if (info.isInsideSecureHardware) "tee" else "software"
      }
    } catch (e: Exception) {
      "software"
    }
  }

  fun deleteAll() {
    listOf(DEVICE_ALIAS, PRESENCE_ALIAS).forEach { if (ks.containsAlias(it)) ks.deleteEntry(it) }
  }

  /** Signature object for a key; for the presence key it must be unlocked by BiometricPrompt first. */
  fun signatureFor(alias: String): Signature {
    val key = ks.getKey(alias, null) as? PrivateKey ?: throw IllegalStateException("no_key")
    return Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
  }

  fun signDevice(payload: String): String {
    val s = signatureFor(DEVICE_ALIAS)
    s.update(payload.toByteArray(Charsets.UTF_8))
    return Encoding.b64url(s.sign())
  }

  fun signDeviceRaw(payload: ByteArray): ByteArray {
    val s = signatureFor(DEVICE_ALIAS)
    s.update(payload)
    return s.sign()
  }
}
