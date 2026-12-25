package app.qasidpay.sandbox.security

import android.app.Activity
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialCancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Platform passkeys through Android Credential Manager (Google Password Manager or any provider).
 * Input = the server's PublicKeyCredentialRequest/CreationOptions JSON, output = the WebAuthn L3
 * `toJSON()` response JSON, posted unchanged to /api/v1/mobile/auth/passkey.
 * Real-world requirement: the RP ID must be a public domain serving /.well-known/assetlinks.json that
 * lists this package + signing cert SHA-256 (localhost cannot be associated - see mobile/docs/ANDROID.md).
 */
class Passkeys(private val activity: () -> Activity?) {
  class Cancelled : Exception("passkey_cancelled")

  fun get(requestJson: String, cb: (Result<String>) -> Unit) {
    val act = activity() ?: return cb(Result.failure(IllegalStateException("no_activity")))
    val cm = CredentialManager.create(act)
    CoroutineScope(Dispatchers.Main).launch {
      try {
        val res = cm.getCredential(act, GetCredentialRequest(listOf(GetPublicKeyCredentialOption(requestJson))))
        val cred = res.credential as? PublicKeyCredential ?: throw IllegalStateException("not_a_passkey")
        cb(Result.success(cred.authenticationResponseJson))
      } catch (e: GetCredentialCancellationException) {
        cb(Result.failure(Cancelled()))
      } catch (e: Exception) {
        cb(Result.failure(Exception("passkey_error:" + e.javaClass.simpleName)))
      }
    }
  }

  fun create(requestJson: String, cb: (Result<String>) -> Unit) {
    val act = activity() ?: return cb(Result.failure(IllegalStateException("no_activity")))
    val cm = CredentialManager.create(act)
    CoroutineScope(Dispatchers.Main).launch {
      try {
        val res: CreateCredentialResponse = cm.createCredential(act, CreatePublicKeyCredentialRequest(requestJson))
        val pk = res as? CreatePublicKeyCredentialResponse ?: throw IllegalStateException("not_a_passkey")
        cb(Result.success(pk.registrationResponseJson))
      } catch (e: CreateCredentialCancellationException) {
        cb(Result.failure(Cancelled()))
      } catch (e: Exception) {
        cb(Result.failure(Exception("passkey_error:" + e.javaClass.simpleName)))
      }
    }
  }
}
