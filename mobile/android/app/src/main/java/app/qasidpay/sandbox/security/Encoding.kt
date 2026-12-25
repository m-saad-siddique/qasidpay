package app.qasidpay.sandbox.security

import java.security.MessageDigest
import java.util.Base64

/**
 * Pure-JVM helpers (no Android imports) so they are unit-tested in app/src/test.
 * Wire formats: mobile/docs/PROTOCOL.md §1 (SPKI b64, DER signatures b64url without padding).
 */
object Encoding {
  /** Fixed DER prefix of a P-256 SubjectPublicKeyInfo; followed by the 65-byte X9.63 point 04||X||Y. */
  val P256_SPKI_HEADER: ByteArray = hex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

  fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
  fun b64Decode(s: String): ByteArray = Base64.getDecoder().decode(s)
  fun b64url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
  fun b64urlDecode(s: String): ByteArray = Base64.getUrlDecoder().decode(s)

  fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
  fun sha256Hex(s: String): String = toHex(sha256(s.toByteArray(Charsets.UTF_8)))

  fun toHex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
  fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

  /** Wrap a raw uncompressed P-256 point (65 bytes, 0x04 prefix) into SPKI DER. */
  fun spkiFromRawP256(raw: ByteArray): ByteArray {
    require(raw.size == 65 && raw[0] == 0x04.toByte()) { "expected a 65-byte uncompressed P-256 point" }
    return P256_SPKI_HEADER + raw
  }

  /** True when the DER bytes are a P-256 SPKI (what Keystore's PublicKey.encoded returns). */
  fun isP256Spki(der: ByteArray): Boolean =
    der.size == 91 && der.copyOfRange(0, P256_SPKI_HEADER.size).contentEquals(P256_SPKI_HEADER)

  /** Pin format used by network_security_config + OkHttp: base64(sha256(SPKI)). */
  fun spkiPin(spki: ByteArray): String = b64(sha256(spki))
}

/**
 * Sandbox integrity token (PROTOCOL §5): base64url(JSON) + "." + base64url(device-key DER signature
 * over the base64url JSON string). Used only when Play Integrity is unavailable (emulator, no cloud
 * project number). The server treats it as "unverified device" - it can never raise trust.
 */
object SandboxToken {
  fun payloadJson(requestHash: String, pkg: String, signatureSha256: String, nonce: String, ts: Long): String {
    fun q(s: String) = "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    return "{\"request_hash\":${q(requestHash)},\"package\":${q(pkg)},\"signature_sha256\":${q(signatureSha256)}," +
      "\"nonce\":${q(nonce)},\"ts\":$ts}"
  }

  /** The string the device key signs (and the first half of the token). */
  fun signingInput(json: String): String = Encoding.b64url(json.toByteArray(Charsets.UTF_8))

  fun token(signingInput: String, derSignature: ByteArray): String = signingInput + "." + Encoding.b64url(derSignature)
}
