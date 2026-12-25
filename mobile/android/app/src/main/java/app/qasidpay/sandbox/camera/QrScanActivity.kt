package app.qasidpay.sandbox.camera

import android.view.View
import androidx.annotation.OptIn
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage

/** Scan & pay: ML Kit bundled barcode model, QR only, on-device. Returns the raw payload text. */
class QrScanActivity : CameraScreen() {
  override val lensFacing = CameraSelector.LENS_FACING_BACK
  override val screenTitle = "Scan a QasidPay code"
  private val scanner by lazy {
    BarcodeScanning.getClient(BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build())
  }

  override fun guide(): View = GuideView(this, oval = false, aspect = 1f)

  override fun onResume() {
    super.onResume()
    setHint("Point the camera at a shop, person or request QR.")
  }

  @OptIn(ExperimentalGetImage::class)
  override fun analyzerUseCase(): ImageAnalysis {
    val ia = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
    ia.setAnalyzer(analyzer) { proxy ->
      val media = proxy.image
      if (media == null) { proxy.close(); return@setAnalyzer }
      scanner.process(InputImage.fromMediaImage(media, proxy.imageInfo.rotationDegrees))
        .addOnSuccessListener { codes ->
          val raw = codes.firstOrNull { !it.rawValue.isNullOrEmpty() }?.rawValue
          if (raw != null && raw.length <= 2048) deliver(mapOf("payload" to raw))
        }
        .addOnCompleteListener { proxy.close() }
    }
    return ia
  }

  override fun onDestroy() { super.onDestroy(); scanner.close() }
}
