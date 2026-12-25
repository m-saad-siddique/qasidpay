package app.qasidpay.sandbox.security

import com.facebook.react.BaseReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.module.model.ReactModuleInfo
import com.facebook.react.module.model.ReactModuleInfoProvider

class QasidSecurityPackage : BaseReactPackage() {
  override fun getModule(name: String, reactContext: ReactApplicationContext): NativeModule? =
    if (name == QasidSecurityModule.NAME) QasidSecurityModule(reactContext) else null

  override fun getReactModuleInfoProvider() = ReactModuleInfoProvider {
    mapOf(
      QasidSecurityModule.NAME to ReactModuleInfo(
        QasidSecurityModule.NAME, QasidSecurityModule.NAME,
        canOverrideExistingModule = false, needsEagerInit = false, isCxxModule = false, isTurboModule = true,
      ),
    )
  }
}
