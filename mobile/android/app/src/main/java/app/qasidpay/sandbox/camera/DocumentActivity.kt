package app.qasidpay.sandbox.camera

import android.graphics.Bitmap
import android.graphics.Matrix
import android.view.View
import android.widget.Button
import android.graphics.drawable.GradientDrawable
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis

/**
 * CNIC capture (front/back) inside a card-shaped guide (ID-1 aspect 85.6 x 54 mm). The user taps
 * "Capture"; the latest analysed frame is rotated upright, scaled to <= 1280 px and re-encoded as
 * JPEG (no EXIF). Nothing is written to disk or the gallery.
 */
class DocumentActivity : CameraScreen() {
  companion object { const val EXTRA_SIDE = "side" }

  override val lensFacing = CameraSelector.LENS_FACING_BACK
  override val screenTitle: String get() = if (intent.getStringExtra(EXTRA_SIDE) == "back") "CNIC - back" else "CNIC - front"
  @Volatile private var latest: Bitmap? = null

  override fun guide(): View = GuideView(this, oval = false, aspect = 85.6f / 54f)

  override fun onResume() {
    super.onResume()
    setHint("Fit the card inside the frame, in good light, then tap Capture.")
  }

  override fun extraControls(): View = Button(this).apply {
    text = "Capture"; isAllCaps = false; setTextColor(0xFF0D1220.toInt()); minHeight = (48 * resources.displayMetrics.density).toInt()
    background = GradientDrawable().apply { setColor(BRAND); cornerRadius = 12 * resources.displayMetrics.density }
    setOnClickListener {
      val b = latest
      if (b == null) setHint("Hold steady - the camera is starting.", NEG)
      else deliver(mapOf("jpegB64" to jpegB64(b, 1280, 88)))
    }
  }

  override fun analyzerUseCase(): ImageAnalysis {
    val ia = ImageAnalysis.Builder()
      .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
      .setOutputImageFormat(ImageAnalysis.OUTPUT_IMAGE_FORMAT_RGBA_8888)
      .build()
    ia.setAnalyzer(analyzer) { proxy ->
      try {
        val raw = proxy.toBitmap()
        val m = Matrix().apply { postRotate(proxy.imageInfo.rotationDegrees.toFloat()) }
        latest = Bitmap.createBitmap(raw, 0, 0, raw.width, raw.height, m, true)
      } catch (_: Exception) {
      } finally { proxy.close() }
    }
    return ia
  }
}
