package app.qasidpay.sandbox

import android.app.Application
import com.facebook.react.PackageList
import com.facebook.react.ReactApplication
import com.facebook.react.ReactHost
import com.facebook.react.ReactNativeApplicationEntryPoint.loadReactNative
import com.facebook.react.defaults.DefaultReactHost.getDefaultReactHost
import app.qasidpay.sandbox.security.PinnedOkHttpFactory
import app.qasidpay.sandbox.security.QasidSecurityPackage

class MainApplication : Application(), ReactApplication {

  override val reactHost: ReactHost by lazy {
    getDefaultReactHost(
      context = applicationContext,
      packageList =
        PackageList(this).packages.apply {
          add(QasidSecurityPackage()) // W12: hardware keys, secure storage, integrity, camera flows
        },
    )
  }

  override fun onCreate() {
    super.onCreate()
    // W12: certificate pinning for every RN fetch (second layer under network_security_config)
    PinnedOkHttpFactory.install()
    loadReactNative(this)
  }
}
