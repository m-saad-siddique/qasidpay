package app.qasidpay.sandbox.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.interfaces.ECPublicKey

/** JVM tests for the pure parts of the native module (wire formats from mobile/docs/PROTOCOL.md). */
class SecurityUnitTest {
  private fun p256() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

  @Test fun sha256HexMatchesNistVector() {
    assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", Encoding.sha256Hex("abc"))
    assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Encoding.sha256Hex(""))
  }

  @Test fun spkiHeaderMatchesJavaEncoding() {
    val pub = p256().public as ECPublicKey
    val der = pub.encoded
    assertTrue(Encoding.isP256Spki(der))
    // raw point -> SPKI must give back exactly the JCA encoding (what iOS sends after wrapping)
    val raw = der.copyOfRange(Encoding.P256_SPKI_HEADER.size, der.size)
    assertTrue(Encoding.spkiFromRawP256(raw).contentEquals(der))
  }

  @Test fun base64urlHasNoPadding() {
    val s = Encoding.b64url(byteArrayOf(-1, -2, -3, -4))
    assertFalse(s.contains("=") || s.contains("+") || s.contains("/"))
    assertTrue(Encoding.b64urlDecode(s).contentEquals(byteArrayOf(-1, -2, -3, -4)))
  }

  @Test fun sandboxTokenVerifiesLikeTheServer() {
    val kp = p256()
    val json = SandboxToken.payloadJson("ab".repeat(32), "app.qasidpay.sandbox", "cd".repeat(32), "nonce_123", 1_766_300_000)
    assertEquals(
      "{\"request_hash\":\"${"ab".repeat(32)}\",\"package\":\"app.qasidpay.sandbox\",\"signature_sha256\":\"${"cd".repeat(32)}\",\"nonce\":\"nonce_123\",\"ts\":1766300000}",
      json,
    )
    val input = SandboxToken.signingInput(json)
    val der = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private); update(input.toByteArray(Charsets.US_ASCII)) }.sign()
    val token = SandboxToken.token(input, der)
    // server side: split on ".", verify DER signature over the ASCII first half, decode JSON
    val (a, b) = token.split(".")
    val ok = Signature.getInstance("SHA256withECDSA").apply { initVerify(kp.public); update(a.toByteArray(Charsets.US_ASCII)) }.verify(Encoding.b64urlDecode(b))
    assertTrue(ok)
    assertEquals(json, String(Encoding.b64urlDecode(a)))
  }

  @Test fun jsonEscapingCannotInjectFields() {
    val json = SandboxToken.payloadJson("x\",\"package\":\"evil", "p", "s", "n", 1)
    assertTrue(json.contains("\\\"package\\\":\\\"evil"))
  }

  @Test fun pinOfCaddyRootIsTheShippedPin() {
    val pem = java.io.File("src/main/res/raw/qasidpay_sandbox_ca.pem").readText()
    val cert = java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(pem.byteInputStream())
    assertEquals(PinnedOkHttpFactory.PIN_PRIMARY.removePrefix("sha256/"), Encoding.spkiPin(cert.publicKey.encoded))
  }

  @Test fun signalParsers() {
    assertEquals(0, SignalRules.tracerPid("Name:\tqp\nTracerPid:\t0\nUid:\t1"))
    assertEquals(4242, SignalRules.tracerPid("TracerPid:\t4242\n"))
    assertTrue(SignalRules.mapsShowFrida("7f00-7f01 r-xp 0 /data/local/tmp/re.frida.server/frida-agent-64.so"))
    assertFalse(SignalRules.mapsShowFrida("7f00-7f01 r-xp 0 /system/lib64/libc.so"))
    assertTrue(SignalRules.threadLooksFrida("gum-js-loop"))
    assertTrue(SignalRules.threadLooksFrida("gmain"))
    assertFalse(SignalRules.threadLooksFrida("mqt_js"))
    assertTrue(SignalRules.mountsShowRoot("magisk /system/bin tmpfs ro 0 0"))
    assertFalse(SignalRules.mountsShowRoot("/dev/block/dm-0 /system ext4 ro 0 0"))
    assertTrue(SignalRules.emulatorFromBuild("google/sdk_gphone64_arm64/emu64a:15/x/1:user/release-keys", "sdk_gphone64_arm64", "Google", "ranchu", "sdk_gphone64_arm64", "google", "emu64a"))
    assertFalse(SignalRules.emulatorFromBuild("google/husky/husky:15/AP4A/1:user/release-keys", "Pixel 8 Pro", "Google", "husky", "husky", "google", "husky"))
    assertTrue(SignalRules.testKeys("test-keys"))
    assertFalse(SignalRules.testKeys("release-keys"))
  }
}
