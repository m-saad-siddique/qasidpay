package app.qasidpay.sandbox.security

/**
 * Pure parsing rules behind collectSignals (unit-tested on the JVM). The Android-facing collector
 * (IntegritySignals.kt) feeds file contents / properties into these.
 */
object SignalRules {
  val SU_PATHS = listOf(
    "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su", "/system/bin/.ext/su",
    "/system/usr/we-need-root/su", "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su",
    "/su/bin/su", "/system/app/Superuser.apk", "/system/etc/init.d/99SuperSUDaemon",
    "/data/adb/magisk", "/data/adb/ksu", "/data/adb/modules", "/cache/.disable_magisk", "/dev/.magisk.unblock",
  )
  val ROOT_PACKAGES = listOf(
    "com.topjohnwu.magisk", "io.github.vvb2060.magisk", "me.weishu.kernelsu", "eu.chainfire.supersu",
    "com.koushikdutta.superuser", "com.noshufou.android.su", "com.kingroot.kinguser", "com.thirdparty.superuser",
    "io.github.huskydg.magisk", "com.fox2code.mmm",
  )
  val HOOK_CLASSES = listOf(
    "de.robv.android.xposed.XposedBridge", "de.robv.android.xposed.XC_MethodHook",
    "org.lsposed.lspd.core.Main", "io.github.lsposed.lspd.core.Main", "com.saurik.substrate.MS",
  )
  private val FRIDA_MAPS = listOf("frida-agent", "frida-gadget", "frida-helper", "libfrida", "gum-js", "linjector")
  private val FRIDA_THREADS = listOf("gum-js-loop", "gmain", "gdbus", "pool-frida", "frida")

  /** "TracerPid:\t1234" in /proc/self/status -> a debugger/ptrace (Frida in ptrace mode too). */
  fun tracerPid(status: String): Int =
    status.lineSequence().firstOrNull { it.startsWith("TracerPid:") }?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0

  fun mapsShowFrida(maps: String): Boolean {
    val lower = maps.lowercase()
    return FRIDA_MAPS.any { lower.contains(it) }
  }

  fun threadLooksFrida(name: String): Boolean {
    val n = name.trim().lowercase()
    // "gmain"/"gdbus" are GLib threads that only Frida's agent brings into an Android app process.
    return FRIDA_THREADS.any { n == it || n.startsWith("$it-") || (it == "frida" && n.contains("frida")) }
  }

  /** Magisk/KernelSU mount overlays visible in /proc/self/mounts. */
  fun mountsShowRoot(mounts: String): Boolean {
    val l = mounts.lowercase()
    return l.contains("magisk") || l.contains("/data/adb") || l.contains("worker") && l.contains("core/mirror") || l.contains("ksu")
  }

  fun emulatorFromBuild(fingerprint: String, model: String, manufacturer: String, hardware: String, product: String, brand: String, device: String): Boolean {
    val f = fingerprint.lowercase()
    return f.startsWith("generic") || f.contains("emulator") || f.contains("/sdk_") || f.contains("sdk_gphone") ||
      model.contains("Emulator") || model.contains("Android SDK built for") || model.startsWith("sdk_") ||
      manufacturer.contains("Genymotion") || hardware == "goldfish" || hardware == "ranchu" || hardware.contains("vbox") ||
      product.contains("sdk") || product.contains("emulator") || product.contains("simulator") ||
      (brand.startsWith("generic") && device.startsWith("generic"))
  }

  /** test-keys builds are signed with public AOSP keys (custom ROMs, often rooted). */
  fun testKeys(tags: String?): Boolean = tags?.contains("test-keys") == true
}
