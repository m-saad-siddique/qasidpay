package app.qasidpay.sandbox.camera

import android.graphics.Bitmap
import android.graphics.Matrix
import android.os.SystemClock
import android.view.View
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.face.Face
import com.google.mlkit.vision.face.FaceDetection
import com.google.mlkit.vision.face.FaceDetectorOptions

/**
 * Active liveness for the sandbox NADRA BVS flow (PROTOCOL §8): the SERVER picks 3 random
 * challenges (blink, turn_left, turn_right, smile); the user performs them in order in front of the
 * front camera; ML Kit's bundled face model (on-device, nothing uploaded) checks each one.
 * Anti-replay rules: exactly one face, and the same ML Kit tracking id for the whole session (a
 * swapped photo/screen restarts the sequence). The final selfie is taken from a frontal, eyes-open
 * frame AFTER the challenges. The server re-checks that the challenges match its liveness session
 * and asks the (sandbox) BVS for the face match - the client result is only one input.
 */
class LivenessActivity : CameraScreen() {
  companion object {
    const val EXTRA_CHALLENGES = "challenges"
    private const val TURN_DEG = 22f
    private const val TIMEOUT_MS = 60_000L
  }

  override val lensFacing = CameraSelector.LENS_FACING_FRONT
  override val screenTitle = "Liveness check"
  private val challenges: List<String> by lazy {
    (intent.getStringArrayExtra(EXTRA_CHALLENGES) ?: arrayOf("blink", "turn_left", "smile"))
      .filter { it in setOf("blink", "turn_left", "turn_right", "smile") }.take(5)
  }
  private val passed = mutableListOf<String>()
  private val scores = mutableListOf<Float>()
  private var trackingId: Int? = null
  private var eyesWereOpen = false
  private var maxFaces = 0
  private val startedAt = SystemClock.elapsedRealtime()
  private var guideView: GuideView? = null
  @Volatile private var done = false

  private val detector by lazy {
    FaceDetection.getClient(
      FaceDetectorOptions.Builder()
        .setPerformanceMode(FaceDetectorOptions.PERFORMANCE_MODE_ACCURATE)
        .setClassificationMode(FaceDetectorOptions.CLASSIFICATION_MODE_ALL)
        .setMinFaceSize(0.25f)
        .enableTracking()
        .build(),
    )
  }

  override fun guide(): View = GuideView(this, oval = true, aspect = 0.78f).also { guideView = it }

  override fun onResume() {
    super.onResume()
    prompt()
  }

  private fun label(c: String) = when (c) {
    "blink" -> "Blink slowly"
    "turn_left" -> "Turn your head to the left"
    "turn_right" -> "Turn your head to the right"
    "smile" -> "Smile"
    else -> c
  }

  private fun prompt() {
    val next = challenges.getOrNull(passed.size)
    if (next == null) setHint("Great. Look straight at the camera for your photo.", POS)
    else setHint("Step ${passed.size + 1} of ${challenges.size}: ${label(next)}")
  }

  override fun analyzerUseCase(): ImageAnalysis {
    val ia = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
    ia.setAnalyzer(analyzer) { proxy -> analyze(proxy) }
    return ia
  }

  @androidx.annotation.OptIn(androidx.camera.core.ExperimentalGetImage::class)
  private fun analyze(proxy: ImageProxy) {
    val media = proxy.image
    if (media == null || done) { proxy.close(); return }
    if (SystemClock.elapsedRealtime() - startedAt > TIMEOUT_MS) {
      done = true
      proxy.close()
      // Partial result: the server answers liveness_failed; the user can retry with a new session.
      deliver(result(selfie = ""))
      return
    }
    detector.process(InputImage.fromMediaImage(media, proxy.imageInfo.rotationDegrees))
      .addOnSuccessListener { faces -> step(faces, proxy) }
      .addOnCompleteListener { proxy.close() }
  }

  private fun step(faces: List<Face>, proxy: ImageProxy) {
    maxFaces = maxOf(maxFaces, faces.size)
    if (faces.size != 1) {
      setHint(if (faces.isEmpty()) "Put your face inside the oval." else "Only one face, please.", NEG)
      runOnUiThread { guideView?.strokeColor = NEG }
      return
    }
    val f = faces[0]
    val id = f.trackingId
    if (trackingId == null) trackingId = id
    else if (id != null && id != trackingId) {
      // A different face object appeared: start again (defeats photo/screen swaps mid-sequence).
      trackingId = id; passed.clear(); scores.clear(); eyesWereOpen = false
      setHint("Face changed - let's start again.", NEG)
      return
    }
    runOnUiThread { guideView?.strokeColor = BRAND }
    val left = f.leftEyeOpenProbability ?: -1f
    val right = f.rightEyeOpenProbability ?: -1f
    val smile = f.smilingProbability ?: -1f
    val yaw = f.headEulerAngleY // ML Kit: positive = face turned towards the person's left side (front camera)

    val next = challenges.getOrNull(passed.size)
    if (next == null) {
      // Selfie: frontal, eyes open, not smiling hard.
      if (kotlin.math.abs(yaw) < 10f && left > 0.6f && right > 0.6f) {
        done = true
        val bmp = upright(proxy)
        deliver(result(selfie = if (bmp != null) jpegB64(bmp, 480) else ""))
      }
      return
    }
    val ok: Float? = when (next) {
      "blink" -> {
        if (left > 0.75f && right > 0.75f) eyesWereOpen = true
        if (eyesWereOpen && left in 0f..0.2f && right in 0f..0.2f) 1f - maxOf(left, right) else null
      }
      "turn_left" -> if (yaw > TURN_DEG) minOf(1f, yaw / 35f) else null
      "turn_right" -> if (yaw < -TURN_DEG) minOf(1f, -yaw / 35f) else null
      "smile" -> if (smile > 0.8f) smile else null
      else -> null
    }
    if (ok != null) {
      passed += next; scores += ok; eyesWereOpen = false
      prompt()
    }
  }

  private fun result(selfie: String): Map<String, Any?> = mapOf(
    "selfieJpegB64" to selfie,
    "passed" to passed.toList(),
    "score" to (if (scores.isEmpty()) 0.0 else scores.average()),
    "faceCount" to maxFaces,
    "detector" to "mlkit-face",
  )

  private fun upright(proxy: ImageProxy): Bitmap? = try {
    val raw = proxy.toBitmap()
    val m = Matrix().apply { postRotate(proxy.imageInfo.rotationDegrees.toFloat()); postScale(-1f, 1f) } // mirror like the preview
    Bitmap.createBitmap(raw, 0, 0, raw.width, raw.height, m, true)
  } catch (e: Exception) { null }

  override fun onDestroy() { super.onDestroy(); detector.close() }
}
