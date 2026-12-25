package app.qasidpay.sandbox.security

import android.Manifest
import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import app.qasidpay.sandbox.MainActivity
import app.qasidpay.sandbox.R

/**
 * Local notifications for the sandbox push channel (the app polls /api/v1/mobile/push/inbox and
 * shows what arrives). Lock-screen visibility is PRIVATE with a generic public version, so money
 * details never show on a locked phone. Real FCM uses the same channel (mobile/docs/ANDROID.md).
 */
object LocalNotifications {
  const val CHANNEL = "qasidpay_alerts"
  private const val PERMISSION_REQUEST = 7201

  private fun ensureChannel(ctx: Context) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
    val nm = ctx.getSystemService(NotificationManager::class.java)
    if (nm.getNotificationChannel(CHANNEL) == null) {
      nm.createNotificationChannel(NotificationChannel(CHANNEL, "Payments and security", NotificationManager.IMPORTANCE_HIGH).apply {
        description = "Money in and out, requests, new sign-ins"
        lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
      })
    }
  }

  fun requestPermissionIfNeeded(activity: Activity?) {
    if (activity == null || Build.VERSION.SDK_INT < 33) return
    if (ContextCompat.checkSelfPermission(activity, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
      ActivityCompat.requestPermissions(activity, arrayOf(Manifest.permission.POST_NOTIFICATIONS), PERMISSION_REQUEST)
    }
  }

  fun show(ctx: Context, activity: Activity?, id: String, title: String, body: String) {
    ensureChannel(ctx)
    if (Build.VERSION.SDK_INT >= 33 &&
      ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
    ) {
      requestPermissionIfNeeded(activity)
      return
    }
    val open = PendingIntent.getActivity(
      ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
      PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
    val public = NotificationCompat.Builder(ctx, CHANNEL).setSmallIcon(R.mipmap.ic_launcher)
      .setContentTitle("QasidPay").setContentText("You have a new notification").build()
    val n = NotificationCompat.Builder(ctx, CHANNEL)
      .setSmallIcon(R.mipmap.ic_launcher)
      .setContentTitle(title.take(120))
      .setContentText(body.take(300))
      .setStyle(NotificationCompat.BigTextStyle().bigText(body.take(300)))
      .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
      .setPublicVersion(public)
      .setAutoCancel(true)
      .setContentIntent(open)
      .setPriority(NotificationCompat.PRIORITY_HIGH)
      .build()
    try {
      NotificationManagerCompat.from(ctx).notify(id.hashCode(), n)
    } catch (_: SecurityException) {
    }
  }
}
