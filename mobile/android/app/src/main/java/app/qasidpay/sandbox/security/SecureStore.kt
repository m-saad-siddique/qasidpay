package app.qasidpay.sandbox.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Small secret store: AES-256-GCM keys in the Android Keystore, only ciphertext + IV in a private
 * SharedPreferences file (excluded from backup and device transfer by data_extraction_rules.xml).
 *   qp_store_v1  - no user auth (device id, prefs)
 *   qp_unlock_v1 - user auth for EVERY use (refresh token): unlock is cryptographic, not a boolean.
 * The pref key is also bound into the GCM AAD, so a ciphertext copied to another slot fails.
 */
class SecureStore(private val context: Context) {
  companion object {
    const val STORE_ALIAS = "qp_store_v1"
    const val UNLOCK_ALIAS = "qp_unlock_v1"
    private const val PREFS = "qp_secure_v1"
    private const val TAG_BITS = 128
  }

  private val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
  private val prefs get() = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

  private fun prefKey(key: String, auth: Boolean) = (if (auth) "a:" else "p:") + key

  private fun secretKey(auth: Boolean): SecretKey {
    val alias = if (auth) UNLOCK_ALIAS else STORE_ALIAS
    (ks.getKey(alias, null) as? SecretKey)?.let { return it }
    val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .setRandomizedEncryptionRequired(true)
    if (auth) {
      b.setUserAuthenticationRequired(true)
      b.setInvalidatedByBiometricEnrollment(true)
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
      } else {
        @Suppress("DEPRECATION")
        b.setUserAuthenticationValidityDurationSeconds(-1)
      }
    }
    val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    gen.init(b.build())
    return gen.generateKey()
  }

  /** Cipher ready to encrypt; for auth=true it must go through BiometricGate before doFinal. */
  fun encryptCipher(auth: Boolean): Cipher =
    try {
      Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, secretKey(auth)) }
    } catch (e: KeyPermanentlyInvalidatedException) {
      // biometrics changed: the old unlock key is dead by design -> make a new one (old secrets are lost)
      ks.deleteEntry(if (auth) UNLOCK_ALIAS else STORE_ALIAS)
      Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, secretKey(auth)) }
    }

  fun finishPut(key: String, auth: Boolean, cipher: Cipher, value: String) {
    cipher.updateAAD(prefKey(key, auth).toByteArray())
    val ct = cipher.doFinal(value.toByteArray(Charsets.UTF_8))
    val blob = Encoding.b64(cipher.iv) + ":" + Encoding.b64(ct)
    prefs.edit().putString(prefKey(key, auth), blob).apply()
  }

  /** null when nothing is stored. Throws KeyPermanentlyInvalidatedException if biometrics changed. */
  fun decryptCipher(key: String, auth: Boolean): Pair<Cipher, ByteArray>? {
    val blob = prefs.getString(prefKey(key, auth), null) ?: return null
    val (iv, ct) = blob.split(":", limit = 2).let { Encoding.b64Decode(it[0]) to Encoding.b64Decode(it[1]) }
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    c.init(Cipher.DECRYPT_MODE, secretKey(auth), GCMParameterSpec(TAG_BITS, iv))
    return c to ct
  }

  fun finishGet(key: String, auth: Boolean, cipher: Cipher, ct: ByteArray): String {
    cipher.updateAAD(prefKey(key, auth).toByteArray())
    return String(cipher.doFinal(ct), Charsets.UTF_8)
  }

  fun delete(key: String) {
    prefs.edit().remove(prefKey(key, false)).remove(prefKey(key, true)).apply()
  }

  fun wipe() {
    prefs.edit().clear().commit()
    listOf(STORE_ALIAS, UNLOCK_ALIAS).forEach { if (ks.containsAlias(it)) ks.deleteEntry(it) }
  }

  fun putPlain(key: String, value: String) = finishPut(key, false, encryptCipher(false), value)
  fun getPlain(key: String): String? = decryptCipher(key, false)?.let { (c, ct) -> finishGet(key, false, c, ct) }
}
