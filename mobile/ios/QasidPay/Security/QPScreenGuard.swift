import Foundation
import UIKit
import UniformTypeIdentifiers
import UserNotifications

/// Screen privacy (MASVS-PLATFORM-3 / MASTG-TEST-0291..):
///  * always: a cover view hides the app in the app switcher snapshot (willResignActive)
///  * sensitive screens (setSecureScreen(true)): the React root view is re-hosted inside the secure canvas
///    of a UITextField with isSecureTextEntry, which iOS blanks in screenshots, screen recordings, AirPlay
///    and QuickTime capture; plus an overlay whenever UIScreen.isCaptured turns on.
/// iOS cannot block a screenshot; the canvas trick makes it come out black.
@objc(QPScreenGuard)
public final class QPScreenGuard: NSObject {
  @objc public static let shared = QPScreenGuard()

  private var secureEnabled = false
  private var coverView: UIView?
  private var captureView: UIView?
  private var secureField: UITextField?
  private weak var hostedView: UIView?
  private var installed = false

  /// Called once from AppDelegate.
  @objc public func install() {
    guard !installed else { return }
    installed = true
    let nc = NotificationCenter.default
    nc.addObserver(self, selector: #selector(willResignActive), name: UIApplication.willResignActiveNotification, object: nil)
    nc.addObserver(self, selector: #selector(didBecomeActive), name: UIApplication.didBecomeActiveNotification, object: nil)
    nc.addObserver(self, selector: #selector(captureChanged), name: UIScreen.capturedDidChangeNotification, object: nil)
    nc.addObserver(self, selector: #selector(screenshotTaken), name: UIApplication.userDidTakeScreenshotNotification, object: nil)
  }

  private var keyWindow: UIWindow? {
    UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .flatMap { $0.windows }
      .first { $0.isKeyWindow }
  }

  // MARK: secure screen

  @objc public func setSecure(_ enabled: Bool) {
    DispatchQueue.main.async {
      self.secureEnabled = enabled
      enabled ? self.hostInSecureCanvas() : self.restoreFromSecureCanvas()
      self.captureChanged()
    }
  }

  private func hostInSecureCanvas() {
    guard secureField == nil, let window = keyWindow, let root = window.rootViewController?.view else { return }
    let field = UITextField(frame: window.bounds)
    field.isSecureTextEntry = true
    field.isUserInteractionEnabled = false
    field.backgroundColor = .clear
    window.addSubview(field)
    window.sendSubviewToBack(field)
    // The secure canvas is the text field's private canvas subview (_UITextLayoutCanvasView on iOS 15-18);
    // its layer is excluded from capture. Fall back to the first/last sublayer if Apple renames it.
    let canvasLayer = field.subviews.first { String(describing: type(of: $0)).contains("Canvas") }?.layer
      ?? field.layer.sublayers?.last
    guard let canvasLayer else { field.removeFromSuperview(); return }
    window.layer.addSublayer(field.layer)
    canvasLayer.addSublayer(root.layer)
    secureField = field
    hostedView = root
  }

  private func restoreFromSecureCanvas() {
    guard let field = secureField else { return }
    if let root = hostedView, let window = keyWindow {
      window.layer.addSublayer(root.layer) // layer goes back to the window's layer tree
    }
    field.layer.removeFromSuperlayer()
    field.removeFromSuperview()
    secureField = nil
    hostedView = nil
  }

  @objc private func captureChanged() {
    DispatchQueue.main.async {
      let captured = UIScreen.main.isCaptured
      if self.secureEnabled && captured {
        guard self.captureView == nil, let window = self.keyWindow else { return }
        let v = self.makeCover(text: "Screen recording is paused on this screen for your security.")
        v.frame = window.bounds
        window.addSubview(v)
        self.captureView = v
      } else {
        self.captureView?.removeFromSuperview()
        self.captureView = nil
      }
    }
  }

  @objc private func screenshotTaken() {
    // Cannot be prevented on iOS; on sensitive screens the secure canvas makes the image blank.
    // Nothing else to do here - we deliberately do not log anything about the screen contents.
  }

  // MARK: app switcher snapshot

  @objc private func willResignActive() {
    guard coverView == nil, let window = keyWindow else { return }
    let v = makeCover(text: "QasidPay")
    v.frame = window.bounds
    window.addSubview(v)
    coverView = v
  }

  @objc private func didBecomeActive() {
    coverView?.removeFromSuperview()
    coverView = nil
  }

  private func makeCover(text: String) -> UIView {
    let blur = UIVisualEffectView(effect: UIBlurEffect(style: .systemThickMaterial))
    blur.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    let label = UILabel()
    label.text = text
    label.numberOfLines = 0
    label.textAlignment = .center
    label.font = .preferredFont(forTextStyle: .headline)
    label.textColor = .label
    label.translatesAutoresizingMaskIntoConstraints = false
    blur.contentView.addSubview(label)
    NSLayoutConstraint.activate([
      label.centerXAnchor.constraint(equalTo: blur.contentView.centerXAnchor),
      label.centerYAnchor.constraint(equalTo: blur.contentView.centerYAnchor),
      label.leadingAnchor.constraint(greaterThanOrEqualTo: blur.contentView.leadingAnchor, constant: 32),
      label.trailingAnchor.constraint(lessThanOrEqualTo: blur.contentView.trailingAnchor, constant: -32),
    ])
    return blur
  }

  // MARK: clipboard hygiene

  /// Local-only (no Universal Clipboard to the user's Mac) and expiring.
  @objc public func copySensitive(_ text: String, clearAfterMs: Double) {
    DispatchQueue.main.async {
      let seconds = max(5.0, min(clearAfterMs / 1000.0, 300.0))
      UIPasteboard.general.setItems([[UTType.plainText.identifier: text]],
                                    options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(seconds)])
    }
  }
}

/// APNs token + local notifications.
@objc(QPPushStore)
public final class QPPushStore: NSObject {
  @objc public static let shared = QPPushStore()
  private let lock = NSLock()
  private var token: String?
  private var waiters: [(String?) -> Void] = []

  /// AppDelegate.didRegisterForRemoteNotificationsWithDeviceToken
  @objc public func setDeviceToken(_ data: Data) {
    let hex = data.map { String(format: "%02x", $0) }.joined()
    lock.lock(); token = hex; let w = waiters; waiters = []; lock.unlock()
    w.forEach { $0(hex) }
  }

  @objc public func registrationFailed() {
    lock.lock(); let w = waiters; waiters = []; lock.unlock()
    w.forEach { $0(nil) }
  }

  func pushToken(completion: @escaping QPCompletion) {
    lock.lock()
    if let token { lock.unlock(); completion(["provider": "apns", "token": token], nil); return }
    var done = false
    let finish: (String?) -> Void = { t in
      if done { return }
      done = true
      completion(t.map { ["provider": "apns", "token": $0] } ?? NSNull(), nil)
    }
    waiters.append(finish)
    lock.unlock()
    UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .badge, .sound]) { _, _ in
      DispatchQueue.main.async { UIApplication.shared.registerForRemoteNotifications() }
    }
    DispatchQueue.main.asyncAfter(deadline: .now() + 6) { [weak self] in
      self?.lock.lock(); self?.waiters.removeAll(); self?.lock.unlock()
      finish(nil) // no APNs (simulator without push support, no entitlement): the app uses the sandbox inbox
    }
  }

  func showLocal(id: String, title: String, body: String) {
    let center = UNUserNotificationCenter.current()
    center.requestAuthorization(options: [.alert, .sound, .badge]) { granted, _ in
      guard granted else { return }
      let content = UNMutableNotificationContent()
      content.title = title
      content.body = body
      content.sound = .default
      content.threadIdentifier = "qasidpay"
      center.add(UNNotificationRequest(identifier: id, content: content, trigger: nil))
    }
  }
}
