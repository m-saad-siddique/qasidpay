package app.qasidpay.sandbox.camera

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import java.io.ByteArrayOutputStream
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Base for the native camera screens (QR, liveness, CNIC). Always FLAG_SECURE (no screenshots,
 * blank in recents/recordings), frames never leave memory, results go back through [ResultBus].
 * Colours = W5 tokens (brand #4f46e5 / #8f8aff, surface #11141b, ink #eef0f5) - camera UI is dark.
 */
abstract class CameraScreen : AppCompatActivity() {
  companion object {
    const val BRAND = 0xFF8F8AFF.toInt()
    const val SURFACE = 0xE611141B.toInt()
    const val INK = 0xFFEEF0F5.toInt()
    const val INK_3 = 0xFF959EB0.toInt()
    const val POS = 0xFF34D399.toInt()
    const val NEG = 0xFFF87171.toInt()
    const val EXTRA_REQUEST = "qp_request_id"
    private const val CAMERA_PERMISSION = 7101
  }

  protected lateinit var preview: PreviewView
  protected lateinit var title: TextView
  protected lateinit var hint: TextView
  protected lateinit var overlay: FrameLayout
  protected val analyzer: ExecutorService = Executors.newSingleThreadExecutor()
  protected var cameraProvider: ProcessCameraProvider? = null
  private var finished = false
  protected val requestId: String get() = intent.getStringExtra(EXTRA_REQUEST) ?: ""

  abstract val lensFacing: Int
  abstract val screenTitle: String
  abstract fun analyzerUseCase(): ImageAnalysis
  open fun guide(): View? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    if (android.os.Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
    setContentView(buildUi())
    if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) start()
    else ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.CAMERA), CAMERA_PERMISSION)
  }

  override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
    super.onRequestPermissionsResult(requestCode, permissions, grantResults)
    if (requestCode != CAMERA_PERMISSION) return
    if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) start() else fail("camera_permission_denied")
  }

  private fun dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

  private fun buildUi(): View {
    val root = FrameLayout(this).apply { setBackgroundColor(Color.BLACK) }
    preview = PreviewView(this).apply { scaleType = PreviewView.ScaleType.FILL_CENTER }
    root.addView(preview, FrameLayout.LayoutParams(-1, -1))
    overlay = FrameLayout(this)
    root.addView(overlay, FrameLayout.LayoutParams(-1, -1))
    guide()?.let { overlay.addView(it, FrameLayout.LayoutParams(-1, -1)) }

    val panel = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      setPadding(dp(20), dp(18), dp(20), dp(22))
      background = GradientDrawable().apply { setColor(SURFACE); cornerRadius = dp(20).toFloat() }
    }
    title = TextView(this).apply { text = screenTitle; setTextColor(INK); textSize = 20f; paint.isFakeBoldText = true }
    hint = TextView(this).apply { setTextColor(INK_3); textSize = 15f; setPadding(0, dp(6), 0, dp(12)) }
    hint.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
    hint.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
    val cancel = Button(this).apply {
      text = "Cancel"; setTextColor(INK); isAllCaps = false; minHeight = dp(48)
      background = GradientDrawable().apply { setColor(0x33FFFFFF); cornerRadius = dp(12).toFloat() }
      setOnClickListener { cancelled() }
    }
    panel.addView(title); panel.addView(hint)
    extraControls()?.let { panel.addView(it) }
    panel.addView(cancel, LinearLayout.LayoutParams(-1, -2))
    root.addView(panel, FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM).apply { setMargins(dp(12), 0, dp(12), dp(24)) })
    return root
  }

  open fun extraControls(): View? = null

  private fun start() {
    val future = ProcessCameraProvider.getInstance(this)
    future.addListener({
      try {
        val provider = future.get()
        cameraProvider = provider
        val pv = Preview.Builder().build().also { it.surfaceProvider = preview.surfaceProvider }
        val selector = CameraSelector.Builder().requireLensFacing(lensFacing).build()
        provider.unbindAll()
        provider.bindToLifecycle(this, selector, pv, analyzerUseCase())
      } catch (e: Exception) {
        fail("camera_unavailable")
      }
    }, ContextCompat.getMainExecutor(this))
  }

  protected fun setHint(text: String, color: Int = INK_3) = runOnUiThread { hint.text = text; hint.setTextColor(color) }

  protected fun deliver(result: Map<String, Any?>) {
    if (finished) return
    finished = true
    ResultBus.complete(requestId, Result.success(result))
    setResult(Activity.RESULT_OK); finish()
  }

  protected fun fail(code: String) {
    if (finished) return
    finished = true
    ResultBus.complete(requestId, Result.failure(Exception(code)))
    finish()
  }

  private fun cancelled() {
    if (finished) return
    finished = true
    ResultBus.complete(requestId, Result.success(mapOf("cancelled" to true)))
    setResult(Activity.RESULT_CANCELED); finish()
  }

  @Deprecated("Back = cancel")
  override fun onBackPressed() { cancelled(); @Suppress("DEPRECATION") super.onBackPressed() }

  override fun onDestroy() {
    super.onDestroy()
    analyzer.shutdown()
    if (!finished) ResultBus.complete(requestId, Result.success(mapOf("cancelled" to true)))
  }

  /** Re-encode as JPEG (Bitmap.compress writes no EXIF: no GPS, no device model) scaled to maxSide. */
  protected fun jpegB64(bmp: Bitmap, maxSide: Int, quality: Int = 85): String {
    val scale = minOf(1f, maxSide.toFloat() / maxOf(bmp.width, bmp.height))
    val out = if (scale < 1f) Bitmap.createScaledBitmap(bmp, (bmp.width * scale).toInt(), (bmp.height * scale).toInt(), true) else bmp
    val bos = ByteArrayOutputStream()
    out.compress(Bitmap.CompressFormat.JPEG, quality, bos)
    return android.util.Base64.encodeToString(bos.toByteArray(), android.util.Base64.NO_WRAP)
  }

  /** A dimmed overlay with a clear rounded "window" (oval for faces, card shape for documents). */
  protected class GuideView(ctx: android.content.Context, private val oval: Boolean, private val aspect: Float) : View(ctx) {
    var strokeColor = BRAND
      set(v) { field = v; invalidate() }
    private val dim = Paint().apply { color = 0x99000000.toInt() }
    private val clear = Paint(Paint.ANTI_ALIAS_FLAG).apply { xfermode = android.graphics.PorterDuffXfermode(android.graphics.PorterDuff.Mode.CLEAR) }
    private val stroke = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeWidth = 8f }
    init { setLayerType(LAYER_TYPE_HARDWARE, null) }
    override fun onDraw(c: Canvas) {
      c.drawRect(0f, 0f, width.toFloat(), height.toFloat(), dim)
      val w = width * if (oval) 0.68f else 0.86f
      val h = w / aspect
      val r = RectF((width - w) / 2, height * 0.36f - h / 2, (width + w) / 2, height * 0.36f + h / 2)
      stroke.color = strokeColor
      if (oval) { c.drawOval(r, clear); c.drawOval(r, stroke) } else { c.drawRoundRect(r, 28f, 28f, clear); c.drawRoundRect(r, 28f, 28f, stroke) }
    }
  }
}

/** One pending native-screen request at a time per id; the module waits on it with a Promise. */
object ResultBus {
  private val waiting = java.util.concurrent.ConcurrentHashMap<String, (Result<Map<String, Any?>>) -> Unit>()
  fun register(id: String, cb: (Result<Map<String, Any?>>) -> Unit) { waiting[id] = cb }
  fun complete(id: String, r: Result<Map<String, Any?>>) { waiting.remove(id)?.invoke(r) }
}
