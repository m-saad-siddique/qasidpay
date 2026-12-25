package app.qasidpay.sandbox.security

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import android.provider.Settings
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Root / emulator / debugger / hook (Frida, Xposed) checks - MASVS-RESILIENCE-1..4.
 * These are RISK SIGNALS for the server's RiskPolicy, never a local yes/no gate: a determined
 * attacker can hide from all of them, so the server combines them with hardware attestation and
 * Play Integrity (which the attacker cannot forge) and signals may only raise risk.
 * `details` names the checks that fired - never file contents, accounts or other PII.
 */
class IntegritySignals(private val context: Context) {
  data class Result(
    val rooted: Boolean, val emulator: Boolean, val debugger: Boolean, val debuggable: Boolean,
    val hooked: Boolean, val frida: Boolean, val adbEnabled: Boolean, val devOptions: Boolean,
    val installer: String?, val signatureSha256: String, val osVersion: String, val securityPatch: String,
    val model: String, val details: List<String>,
  )

  fun collect(): Result {
    val details = mutableListOf<String>()

    // ---- root ----
    val suPath = SignalRules.SU_PATHS.firstOrNull { safe { File(it).exists() } == true }
    if (suPath != null) details += "root:path"
    val rootPkg = SignalRules.ROOT_PACKAGES.firstOrNull { isInstalled(it) }
    if (rootPkg != null) details += "root:package"
    val testKeys = SignalRules.testKeys(Build.TAGS)
    if (testKeys) details += "root:test_keys"
    val roDebuggable = prop("ro.debuggable") == "1"
    val roSecure0 = prop("ro.secure") == "0"
    if (roDebuggable) details += "root:ro.debuggable"
    if (roSecure0) details += "root:ro.secure=0"
    val mounts = safe { File("/proc/self/mounts").readText() } ?: ""
    val mountRoot = SignalRules.mountsShowRoot(mounts)
    if (mountRoot) details += "root:mounts"
    val systemRw = mounts.lineSequence().any { l -> l.split(" ").let { it.size > 3 && it[1] == "/system" && it[3].split(",").contains("rw") } }
    if (systemRw) details += "root:system_rw"
    val emulator = SignalRules.emulatorFromBuild(Build.FINGERPRINT, Build.MODEL, Build.MANUFACTURER, Build.HARDWARE, Build.PRODUCT, Build.BRAND, Build.DEVICE) ||
      prop("ro.kernel.qemu") == "1" || prop("ro.boot.qemu") == "1"
    if (emulator) details += "emulator:build"
    // ro.debuggable=1 is normal on emulator images; count it as root only on real hardware.
    val rooted = suPath != null || rootPkg != null || mountRoot || systemRw || (!emulator && (testKeys || roDebuggable || roSecure0))

    // ---- debugger ----
    val tracer = SignalRules.tracerPid(safe { File("/proc/self/status").readText() } ?: "")
    val debugger = Debug.isDebuggerConnected() || Debug.waitingForDebugger() || tracer != 0
    if (debugger) details += if (tracer != 0) "debug:tracer_pid" else "debug:jdwp"
    val debuggable = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
    if (debuggable) details += "app:debuggable"

    // ---- Frida ----
    val mapsFrida = SignalRules.mapsShowFrida(safe { File("/proc/self/maps").readText() } ?: "")
    if (mapsFrida) details += "frida:maps"
    val threadFrida = safe {
      File("/proc/self/task").listFiles()?.any { t -> SignalRules.threadLooksFrida(safe { File(t, "comm").readText() } ?: "") }
    } == true
    if (threadFrida) details += "frida:thread"
    val portFrida = listOf(27042, 27047).any { portOpen(it) }
    if (portFrida) details += "frida:port"
    val frida = mapsFrida || threadFrida || portFrida

    // ---- hook frameworks ----
    val hookClass = SignalRules.HOOK_CLASSES.any { cls -> safe { Class.forName(cls); true } == true }
    val hookStack = Throwable().stackTrace.any { it.className.contains("xposed", true) || it.className.contains("lsposed", true) || it.className.contains("substrate", true) }
    if (hookClass) details += "hook:class"
    if (hookStack) details += "hook:stack"
    val hooked = hookClass || hookStack || frida

    // ---- developer settings ----
    val cr = context.contentResolver
    val adb = safe { Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1 } == true
    val dev = safe { Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1 } == true

    return Result(
      rooted = rooted, emulator = emulator, debugger = debugger, debuggable = debuggable, hooked = hooked, frida = frida,
      adbEnabled = adb, devOptions = dev, installer = installer(), signatureSha256 = signingCertSha256(),
      osVersion = Build.VERSION.RELEASE ?: "", securityPatch = Build.VERSION.SECURITY_PATCH ?: "",
      model = Build.MODEL ?: "", details = details,
    )
  }

  private fun isInstalled(pkg: String): Boolean = safe {
    if (Build.VERSION.SDK_INT >= 33) context.packageManager.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
    else @Suppress("DEPRECATION") context.packageManager.getPackageInfo(pkg, 0)
    true
  } == true

  private fun installer(): String? = safe {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) context.packageManager.getInstallSourceInfo(context.packageName).installingPackageName
    else @Suppress("DEPRECATION") context.packageManager.getInstallerPackageName(context.packageName)
  }

  /** SHA-256 of the APK signing certificate (lets the server spot a re-signed / repackaged app). */
  @SuppressLint("PackageManagerGetSignatures")
  fun signingCertSha256(): String = safe {
    val pm = context.packageManager
    val sigs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      val info = if (Build.VERSION.SDK_INT >= 33) pm.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
      else pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
      info.signingInfo?.apkContentsSigners
    } else {
      @Suppress("DEPRECATION")
      pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
    }
    sigs?.firstOrNull()?.let { Encoding.toHex(Encoding.sha256(it.toByteArray())) }
  } ?: ""

  private fun portOpen(port: Int): Boolean = safe {
    Socket().use { s -> s.connect(InetSocketAddress("127.0.0.1", port), 80); true }
  } == true

  @SuppressLint("PrivateApi")
  private fun prop(name: String): String? = safe {
    val c = Class.forName("android.os.SystemProperties")
    c.getMethod("get", String::class.java).invoke(null, name) as? String
  }

  private inline fun <T> safe(block: () -> T?): T? = try { block() } catch (e: Throwable) { null }
}
