# Add project specific ProGuard rules here.
# By default, the flags in this file are appended to flags specified
# in /usr/local/Cellar/android-sdk/24.3.3/tools/proguard/proguard-android.txt
# You can edit the include path and order by changing the proguardFiles
# directive in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# Add any project specific keep options here:

# ---------------- W12 (QasidPay) ----------------
# R8 obfuscates and shrinks everything else (MASVS-RESILIENCE-3). Keep only what is reached by
# reflection/JNI: the Turbo module and its codegen spec (looked up by name from C++), RN annotations.
-keep class app.qasidpay.sandbox.security.QasidSecurityModule { *; }
-keep class app.qasidpay.sandbox.security.NativeQasidSecuritySpec { *; }
-keep class app.qasidpay.sandbox.security.QasidSecurityPackage { *; }
-keep @com.facebook.proguard.annotations.DoNotStrip class * { *; }
-keepclassmembers class * { @com.facebook.proguard.annotations.DoNotStrip *; }
-keep class com.facebook.react.turbomodule.** { *; }
-keep class com.facebook.jni.** { *; }

# Strip every android.util.Log call from release bytecode: no PII/secret can reach logcat (MASVS-STORAGE-2).
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
    public static int e(...);
    public static int wtf(...);
    public static boolean isLoggable(java.lang.String, int);
}
# Kotlin null-check intrinsics leak parameter names into messages; drop them in release.
-assumenosideeffects class kotlin.jvm.internal.Intrinsics {
    public static void checkNotNull(...);
    public static void checkNotNullParameter(...);
    public static void checkParameterIsNotNull(...);
    public static void checkNotNullExpressionValue(...);
    public static void checkExpressionValueIsNotNull(...);
}
-repackageclasses 'q'
-allowaccessmodification
-renamesourcefileattribute q
-keepattributes SourceFile,LineNumberTable

# ML Kit / Play Integrity / Credential Manager ship their own consumer rules; Credential Manager needs:
-if class androidx.credentials.CredentialManager
-keep class androidx.credentials.playservices.** { *; }
-dontwarn com.google.android.gms.**
