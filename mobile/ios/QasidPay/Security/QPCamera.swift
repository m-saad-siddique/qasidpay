import Foundation
import UIKit
import AVFoundation
import Vision

/// Native camera screens (QR scan, liveness selfie, document). They are presented modally above React,
/// run fully on-device, and hand back only the result. Liveness uses Apple Vision (no network, no model files).
enum QPCamera {
  static func topViewController() -> UIViewController? {
    let window = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap { $0.windows }.first { $0.isKeyWindow }
    var top = window?.rootViewController
    while let presented = top?.presentedViewController { top = presented }
    return top
  }

  static func withCameraPermission(_ completion: @escaping (Bool) -> Void) {
    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .authorized: completion(true)
    case .notDetermined: AVCaptureDevice.requestAccess(for: .video) { ok in DispatchQueue.main.async { completion(ok) } }
    default: completion(false)
    }
  }

  static func present(_ vc: UIViewController, reject: @escaping QPCompletion) {
    withCameraPermission { ok in
      guard ok else { reject(nil, QPError.make("camera_denied", "camera permission denied")); return }
      guard let top = topViewController() else { reject(nil, QPError.make("no_ui", "no view controller to present from")); return }
      vc.modalPresentationStyle = .fullScreen
      top.present(vc, animated: true)
    }
  }

  static func jpegBase64(_ image: UIImage, maxSide: CGFloat, quality: CGFloat) -> String? {
    let scale = min(1, maxSide / max(image.size.width, image.size.height))
    let size = CGSize(width: floor(image.size.width * scale), height: floor(image.size.height * scale))
    let format = UIGraphicsImageRendererFormat.default()
    format.scale = 1
    let resized = UIGraphicsImageRenderer(size: size, format: format).image { _ in image.draw(in: CGRect(origin: .zero, size: size)) }
    // Re-encoding drops EXIF/GPS metadata as a side effect (data minimisation).
    return resized.jpegData(compressionQuality: quality)?.base64EncodedString()
  }
}

// MARK: - shared camera chrome

class QPCameraViewController: UIViewController {
  let session = AVCaptureSession()
  let sessionQueue = DispatchQueue(label: "app.qasidpay.camera")
  let instruction = UILabel()
  var previewLayer: AVCaptureVideoPreviewLayer?
  var finished = false

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black
    let preview = AVCaptureVideoPreviewLayer(session: session)
    preview.videoGravity = .resizeAspectFill
    view.layer.addSublayer(preview)
    previewLayer = preview

    instruction.textColor = .white
    instruction.font = .preferredFont(forTextStyle: .title3)
    instruction.numberOfLines = 0
    instruction.textAlignment = .center
    instruction.adjustsFontForContentSizeCategory = true
    instruction.translatesAutoresizingMaskIntoConstraints = false
    instruction.accessibilityTraits = .updatesFrequently
    view.addSubview(instruction)

    let cancel = UIButton(type: .system)
    cancel.setTitle("Cancel", for: .normal)
    cancel.titleLabel?.font = .preferredFont(forTextStyle: .headline)
    cancel.tintColor = .white
    cancel.translatesAutoresizingMaskIntoConstraints = false
    cancel.addTarget(self, action: #selector(cancelTapped), for: .touchUpInside)
    view.addSubview(cancel)

    NSLayoutConstraint.activate([
      instruction.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
      instruction.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
      instruction.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 24),
      cancel.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      cancel.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -24),
      cancel.heightAnchor.constraint(greaterThanOrEqualToConstant: 48),
    ])
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    previewLayer?.frame = view.bounds
  }

  override func viewWillAppear(_ animated: Bool) {
    super.viewWillAppear(animated)
    sessionQueue.async { if !self.session.isRunning { self.session.startRunning() } }
  }

  override func viewWillDisappear(_ animated: Bool) {
    super.viewWillDisappear(animated)
    sessionQueue.async { if self.session.isRunning { self.session.stopRunning() } }
  }

  func addInput(position: AVCaptureDevice.Position) -> Bool {
    guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: position),
          let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input) else { return false }
    session.addInput(input)
    return true
  }

  @objc func cancelTapped() { finish(cancelled: true) }
  func finish(cancelled: Bool) { dismiss(animated: true) }
}

// MARK: - QR

final class QPQrScannerViewController: QPCameraViewController, AVCaptureMetadataOutputObjectsDelegate {
  var completion: ((String?) -> Void)?

  override func viewDidLoad() {
    super.viewDidLoad()
    instruction.text = "Point the camera at a QasidPay QR code"
    session.beginConfiguration()
    session.sessionPreset = .high
    let ok = addInput(position: .back)
    let output = AVCaptureMetadataOutput()
    if ok, session.canAddOutput(output) {
      session.addOutput(output)
      output.setMetadataObjectsDelegate(self, queue: .main)
      output.metadataObjectTypes = output.availableMetadataObjectTypes.contains(.qr) ? [.qr] : []
    }
    session.commitConfiguration()
    if !ok { instruction.text = "No camera available" }
  }

  func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
    guard !finished, let code = objects.compactMap({ $0 as? AVMetadataMachineReadableCodeObject }).first?.stringValue,
          !code.isEmpty, code.count <= 2048 else { return }
    finished = true
    UINotificationFeedbackGenerator().notificationOccurred(.success)
    dismiss(animated: true) { self.completion?(code) }
  }

  override func finish(cancelled: Bool) {
    guard !finished else { return }
    finished = true
    dismiss(animated: true) { self.completion?(nil) }
  }
}

// MARK: - Liveness

/// Active liveness: the server picks the challenges (blink, turn_left, turn_right, smile); we check them
/// with Vision face landmarks on live frames, then take the selfie on a frontal, eyes-open frame.
/// More than one face in view at any time fails the session (someone holding a photo next to their face).
final class QPLivenessViewController: QPCameraViewController, AVCaptureVideoDataOutputSampleBufferDelegate {
  var challenges: [String] = []
  var completion: (([String: Any]?, NSError?) -> Void)?

  private var index = 0
  private var passed: [String] = []
  private var confidences: [Float] = []
  private var maxFaces = 0
  private var eyesOpenSeen = false
  private var mouthBaseline: CGFloat?
  private var selfie: UIImage?
  private var lastProcessed = Date.distantPast
  private let started = Date()
  private let timeout: TimeInterval = 40
  private let ciContext = CIContext()

  // Thresholds (tuned for Vision normalized landmarks; documented in docs/upgrade/W12-mobile.md)
  private let yawTurn: Double = 0.30     // radians (~17 degrees)
  private let eyeClosed: CGFloat = 0.12  // eye height / width
  private let eyeOpen: CGFloat = 0.20
  private let smileGain: CGFloat = 1.18  // mouth width vs neutral baseline

  override func viewDidLoad() {
    super.viewDidLoad()
    challenges = challenges.filter { ["blink", "turn_left", "turn_right", "smile"].contains($0) }
    if challenges.isEmpty { challenges = ["blink"] }
    updateInstruction()
    session.beginConfiguration()
    session.sessionPreset = .vga640x480
    let ok = addInput(position: .front)
    let output = AVCaptureVideoDataOutput()
    output.alwaysDiscardsLateVideoFrames = true
    output.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA]
    if ok, session.canAddOutput(output) {
      session.addOutput(output)
      output.setSampleBufferDelegate(self, queue: DispatchQueue(label: "app.qasidpay.liveness"))
    }
    session.commitConfiguration()
    if !ok { instruction.text = "No front camera available" }
  }

  private func updateInstruction() {
    let text: String
    if index >= challenges.count {
      text = "Look straight at the camera"
    } else {
      switch challenges[index] {
      case "blink": text = "Blink slowly"
      case "turn_left": text = "Turn your head to the left"
      case "turn_right": text = "Turn your head to the right"
      case "smile": text = "Smile"
      default: text = "Follow the instruction"
      }
    }
    DispatchQueue.main.async {
      self.instruction.text = text
      UIAccessibility.post(notification: .announcement, argument: text)
    }
  }

  func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer, from connection: AVCaptureConnection) {
    guard !finished else { return }
    let now = Date()
    if now.timeIntervalSince(started) > timeout { complete(); return }
    guard now.timeIntervalSince(lastProcessed) > 0.08, let pixels = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
    lastProcessed = now

    let request = VNDetectFaceLandmarksRequest()
    if #available(iOS 15.0, *) { request.revision = VNDetectFaceLandmarksRequestRevision3 }
    // Front camera, portrait: the buffer is landscape; .leftMirrored maps it to what the user sees.
    let handler = VNImageRequestHandler(cvPixelBuffer: pixels, orientation: .leftMirrored, options: [:])
    guard (try? handler.perform([request])) != nil else { return }
    let faces = request.results ?? []
    maxFaces = max(maxFaces, faces.count)
    if faces.count > 1 { DispatchQueue.main.async { self.instruction.text = "Only one face in view, please" }; return }
    guard let face = faces.first, let lm = face.landmarks else { return }

    let leftEye = aspect(lm.leftEye), rightEye = aspect(lm.rightEye)
    let eyesOpen = min(leftEye, rightEye) > eyeOpen
    let eyesClosed = max(leftEye, rightEye) < eyeClosed
    let mouth = width(lm.outerLips)
    let yaw = face.yaw?.doubleValue ?? 0

    if mouthBaseline == nil, eyesOpen, abs(yaw) < 0.12, mouth > 0 { mouthBaseline = mouth }

    if index < challenges.count {
      var ok = false
      switch challenges[index] {
      case "blink":
        if eyesOpen { eyesOpenSeen = true }
        ok = eyesOpenSeen && eyesClosed
      case "turn_left": ok = yaw < -yawTurn   // Vision yaw is negative when the face turns to the user's left (mirrored)
      case "turn_right": ok = yaw > yawTurn
      case "smile": if let b = mouthBaseline, b > 0 { ok = mouth / b > smileGain }
      default: ok = false
      }
      if ok {
        passed.append(challenges[index])
        confidences.append(face.confidence)
        index += 1
        eyesOpenSeen = false
        DispatchQueue.main.async { UIImpactFeedbackGenerator(style: .light).impactOccurred() }
        updateInstruction()
      }
    } else if eyesOpen, abs(yaw) < 0.15, selfie == nil {
      let ci = CIImage(cvPixelBuffer: pixels).oriented(.leftMirrored)
      if let cg = ciContext.createCGImage(ci, from: ci.extent) { selfie = UIImage(cgImage: cg) }
      complete()
    }
  }

  private func aspect(_ region: VNFaceLandmarkRegion2D?) -> CGFloat {
    guard let pts = region?.normalizedPoints, pts.count >= 4 else { return 0 }
    let xs = pts.map(\.x), ys = pts.map(\.y)
    let w = (xs.max() ?? 0) - (xs.min() ?? 0)
    return w > 0 ? ((ys.max() ?? 0) - (ys.min() ?? 0)) / w : 0
  }

  private func width(_ region: VNFaceLandmarkRegion2D?) -> CGFloat {
    guard let xs = region?.normalizedPoints.map(\.x), !xs.isEmpty else { return 0 }
    return (xs.max() ?? 0) - (xs.min() ?? 0)
  }

  private func complete() {
    DispatchQueue.main.async {
      guard !self.finished else { return }
      self.finished = true
      let ratio = Double(self.passed.count) / Double(max(1, self.challenges.count))
      let conf = self.confidences.isEmpty ? 0 : Double(self.confidences.reduce(0, +)) / Double(self.confidences.count)
      var score = ratio * (0.5 + 0.5 * conf)
      if self.maxFaces > 1 || self.selfie == nil { score = min(score, 0.4) }
      let jpeg = self.selfie.flatMap { QPCamera.jpegBase64($0, maxSide: 480, quality: 0.8) } ?? ""
      let result: [String: Any] = [
        "selfieJpegB64": jpeg,
        "passed": self.passed,
        "score": (score * 1000).rounded() / 1000,
        "faceCount": self.maxFaces,
        "detector": "apple-vision",
      ]
      self.dismiss(animated: true) { self.completion?(result, nil) }
    }
  }

  override func finish(cancelled: Bool) {
    guard !finished else { return }
    finished = true
    dismiss(animated: true) { self.completion?(nil, QPError.make("liveness_cancelled", "user cancelled the liveness check")) }
  }
}

// MARK: - Document

final class QPDocumentViewController: QPCameraViewController, AVCapturePhotoCaptureDelegate {
  var side = "front"
  var completion: ((String?, NSError?) -> Void)?
  private let photo = AVCapturePhotoOutput()

  override func viewDidLoad() {
    super.viewDidLoad()
    instruction.text = side == "back" ? "Place the back of your CNIC inside the frame" : "Place the front of your CNIC inside the frame"
    session.beginConfiguration()
    session.sessionPreset = .photo
    let ok = addInput(position: .back)
    if ok, session.canAddOutput(photo) { session.addOutput(photo) }
    session.commitConfiguration()

    let frame = UIView()
    frame.layer.borderColor = UIColor.white.cgColor
    frame.layer.borderWidth = 2
    frame.layer.cornerRadius = 12
    frame.isUserInteractionEnabled = false
    frame.translatesAutoresizingMaskIntoConstraints = false
    view.addSubview(frame)

    let shutter = UIButton(type: .system)
    shutter.setTitle("Take photo", for: .normal)
    shutter.titleLabel?.font = .preferredFont(forTextStyle: .title2)
    shutter.tintColor = .white
    shutter.accessibilityLabel = "Take photo of the card"
    shutter.translatesAutoresizingMaskIntoConstraints = false
    shutter.addTarget(self, action: #selector(capture), for: .touchUpInside)
    view.addSubview(shutter)
    NSLayoutConstraint.activate([
      frame.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      frame.centerYAnchor.constraint(equalTo: view.centerYAnchor),
      frame.widthAnchor.constraint(equalTo: view.widthAnchor, multiplier: 0.86),
      frame.heightAnchor.constraint(equalTo: frame.widthAnchor, multiplier: 0.63), // ID-1 card ratio
      shutter.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      shutter.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -88),
      shutter.heightAnchor.constraint(greaterThanOrEqualToConstant: 56),
    ])
  }

  @objc private func capture() {
    guard !finished else { return }
    photo.capturePhoto(with: AVCapturePhotoSettings(), delegate: self)
  }

  func photoOutput(_ output: AVCapturePhotoOutput, didFinishProcessingPhoto p: AVCapturePhoto, error: Error?) {
    guard !finished, let data = p.fileDataRepresentation(), let image = UIImage(data: data) else { return }
    finished = true
    let b64 = QPCamera.jpegBase64(image, maxSide: 1280, quality: 0.8)
    dismiss(animated: true) {
      b64 != nil ? self.completion?(b64, nil) : self.completion?(nil, QPError.make("capture_failed", "could not encode the photo"))
    }
  }

  override func finish(cancelled: Bool) {
    guard !finished else { return }
    finished = true
    dismiss(animated: true) { self.completion?(nil, QPError.make("capture_cancelled", "user cancelled")) }
  }
}
