package app.qasidpay.sandbox.security

import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/**
 * BiometricPrompt bound to a CryptoObject: success only means something because the Keystore then
 * lets THIS Signature/Cipher run once (MASTG-TEST-0018 / MASVS-AUTH-2: no boolean-only biometrics).
 */
object BiometricGate {
  class Cancelled(msg: String) : Exception(msg)
  class Failed(msg: String) : Exception(msg)

  fun authenticate(
    activity: FragmentActivity,
    title: String,
    subtitle: String,
    crypto: BiometricPrompt.CryptoObject,
    allowDeviceCredential: Boolean,
    onResult: (Result<BiometricPrompt.CryptoObject>) -> Unit,
  ) {
    activity.runOnUiThread {
      val executor = ContextCompat.getMainExecutor(activity)
      val prompt = BiometricPrompt(activity, executor, object : BiometricPrompt.AuthenticationCallback() {
        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
          val c = result.cryptoObject
          if (c == null) onResult(Result.failure(Failed("no_crypto_object"))) else onResult(Result.success(c))
        }

        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
          val cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
            errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON || errorCode == BiometricPrompt.ERROR_CANCELED
          onResult(Result.failure(if (cancelled) Cancelled("presence_cancelled") else Failed("biometric_error_$errorCode")))
        }
        // onAuthenticationFailed = one wrong finger; the prompt stays open, nothing to do.
      })
      val info = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
        .setConfirmationRequired(true)
      // Device credential + CryptoObject is only allowed from API 30 with the androidx API.
      if (allowDeviceCredential && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        info.setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
      } else {
        info.setAllowedAuthenticators(BIOMETRIC_STRONG).setNegativeButtonText("Cancel")
      }
      prompt.authenticate(info.build(), crypto)
    }
  }

  /** available = hardware present; enrolled = at least one strong biometric enrolled. */
  fun status(activity: android.content.Context): Triple<Boolean, Boolean, String> {
    val bm = BiometricManager.from(activity)
    val r = bm.canAuthenticate(BIOMETRIC_STRONG)
    val available = r != BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE && r != BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE
    val enrolled = r == BiometricManager.BIOMETRIC_SUCCESS
    val pm = activity.packageManager
    val kinds = buildList {
      if (pm.hasSystemFeature("android.hardware.fingerprint")) add("fingerprint")
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        if (pm.hasSystemFeature("android.hardware.biometrics.face")) add("face")
        if (pm.hasSystemFeature("android.hardware.biometrics.iris")) add("iris")
      }
    }
    val type = when {
      !available -> "none"
      kinds.size > 1 -> "multiple"
      kinds.size == 1 -> kinds[0]
      else -> "fingerprint"
    }
    return Triple(available, enrolled, type)
  }
}
