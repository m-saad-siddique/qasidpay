package app.qasidpay.sandbox.security

import com.facebook.react.modules.network.OkHttpClientFactory
import com.facebook.react.modules.network.OkHttpClientProvider
import com.facebook.react.modules.network.ReactCookieJarContainer
import okhttp3.CertificatePinner
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.TlsVersion
import java.util.concurrent.TimeUnit

/**
 * Second pinning layer for React Native's fetch (OkHttp), on top of res/xml/network_security_config.xml.
 * Same pins: SPKI SHA-256 of Caddy's local root CA (Caddy rotates leaf keys every 12 h and the
 * intermediate every 7 days, so the stable anchor is pinned) + a backup pin for a key that is kept
 * offline (the placeholder here is documented in mobile/docs/ANDROID.md). Production pins the
 * issuing CA keys of the real domain + the backup key, and ships an app update before rotating.
 */
object PinnedOkHttpFactory : OkHttpClientFactory {
  const val PIN_PRIMARY = "sha256/Tm5s7Dg8VrKYwU4CeIgRJl31sosZ5et8mGMFJz2H6Qg="
  const val PIN_BACKUP = "sha256/5sFeKJ5rWKbM7bNoiy+SRMGIirUcJi0hJkhzOmHPhlQ="
  val PINNED_HOSTS = listOf("localhost", "sandbox.qasidpay.example")

  override fun createNewNetworkModuleClient(): OkHttpClient {
    val pinner = CertificatePinner.Builder().apply {
      PINNED_HOSTS.forEach { add(it, PIN_PRIMARY, PIN_BACKUP) }
    }.build()
    // TLS 1.3 first (Caddy only speaks 1.3); MODERN_TLS keeps 1.2 for other hosts. Cleartext is
    // allowed by OkHttp only where network_security_config allows it (Metro in debug builds).
    val tls = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2).build()
    return OkHttpClientProvider.createClientBuilder()
      .certificatePinner(pinner)
      .connectionSpecs(listOf(tls, ConnectionSpec.CLEARTEXT))
      .connectTimeout(15, TimeUnit.SECONDS)
      .readTimeout(30, TimeUnit.SECONDS)
      .cookieJar(ReactCookieJarContainer()) // the API is token-based; no cookies are kept between calls
      .build()
  }

  fun install() = OkHttpClientProvider.setOkHttpClientFactory(this)
}
