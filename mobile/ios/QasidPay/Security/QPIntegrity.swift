import Foundation
import UIKit
import DeviceCheck
import CryptoKit
import MachO
import Darwin

/// Integrity signals + App Attest (PROTOCOL.md §5, §6).
/// Signals are RISK INPUT ONLY: the server combines them with the App Attest verdict and they can only
/// raise risk. A determined attacker can patch any of these checks - which is why money decisions rely on
/// the server-verified attestation and the hardware-bound keys, not on this list.
enum QPIntegrity {
  // MARK: signals

  static let jailbreakPaths = [
    "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app", "/Applications/Filza.app",
    "/Library/MobileSubstrate/MobileSubstrate.dylib", "/Library/MobileSubstrate/DynamicLibraries",
    "/usr/lib/libsubstrate.dylib", "/usr/lib/libhooker.dylib", "/usr/lib/TweakInject", "/usr/libexec/cydia",
    "/bin/bash", "/usr/sbin/sshd", "/usr/bin/ssh", "/etc/apt", "/private/var/lib/apt/", "/private/var/lib/cydia",
    "/var/jb", "/var/binpack", "/private/preboot/jb", "/usr/lib/libjailbreak.dylib", "/.bootstrapped", "/.installed_dopamine",
  ]
  static let jailbreakSchemes = ["cydia://", "sileo://", "zbra://", "filza://", "undecimus://"]
  static let hookLibraries = ["frida", "fridagadget", "gum-js", "mobilesubstrate", "substrate", "libhooker", "substitute",
                              "ellekit", "tweakinject", "cycript", "sslkillswitch", "liberty", "shadow", "flex"]

  /// Must run on the main thread (UIApplication.canOpenURL).
  static func collectSignals() -> [String: Any] {
    var details: [String] = []

    var rooted = false
    for p in jailbreakPaths where FileManager.default.fileExists(atPath: p) {
      rooted = true; details.append("path:\(p)")
    }
    // Sandbox escape test: an App Store app must not be able to write outside its container.
    let probe = "/private/qp_jb_probe_\(UUID().uuidString)"
    if (try? "x".write(toFile: probe, atomically: false, encoding: .utf8)) != nil {
      rooted = true; details.append("sandbox_write")
      try? FileManager.default.removeItem(atPath: probe)
    }
    for s in jailbreakSchemes {
      if let url = URL(string: s), UIApplication.shared.canOpenURL(url) { rooted = true; details.append("scheme:\(s)") }
    }
    // Symlinked system folders are a classic rootful-jailbreak artefact.
    for p in ["/Applications", "/Library/Ringtones", "/usr/arm-apple-darwin9"] {
      if let attrs = try? FileManager.default.attributesOfItem(atPath: p), attrs[.type] as? FileAttributeType == .typeSymbolicLink {
        rooted = true; details.append("symlink:\(p)")
      }
    }

    var hooked = false
    var frida = false
    if let dyld = getenv("DYLD_INSERT_LIBRARIES"), strlen(dyld) > 0 { hooked = true; details.append("env:DYLD_INSERT_LIBRARIES") }
    let count = _dyld_image_count()
    for i in 0..<count {
      guard let cName = _dyld_get_image_name(i) else { continue }
      let name = String(cString: cName).lowercased()
      for lib in hookLibraries where name.contains(lib) {
        hooked = true
        if lib.hasPrefix("frida") || lib == "gum-js" { frida = true }
        details.append("dylib:\((name as NSString).lastPathComponent)")
        break
      }
    }
    if fridaPortOpen() { frida = true; hooked = true; details.append("port:27042") }

    let debugger = isTraced()
    if debugger { details.append("ptrace:P_TRACED") }

    #if targetEnvironment(simulator)
      let emulator = true
      details.append("simulator")
    #else
      let emulator = false
    #endif

    #if DEBUG
      let debuggable = true
    #else
      let debuggable = false
    #endif

    return [
      "rooted": rooted,
      "emulator": emulator,
      "debugger": debugger,
      "debuggable": debuggable,
      "hooked": hooked,
      "frida": frida,
      "adbEnabled": false, // no such thing on iOS
      "devOptions": false, // Developer Mode has no public API
      "installer": installer() as Any,
      "signatureSha256": signatureSha256(),
      "osVersion": UIDevice.current.systemVersion,
      "securityPatch": "", // iOS ships security fixes with the OS version itself
      "model": machineModel(),
      "details": details,
    ]
  }

  /// sysctl KERN_PROC: P_TRACED is set while a debugger (lldb, frida-trace via ptrace) is attached.
  static func isTraced() -> Bool {
    var info = kinfo_proc()
    var size = MemoryLayout<kinfo_proc>.stride
    var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
    let r = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
    return r == 0 && (info.kp_proc.p_flag & P_TRACED) != 0
  }

  /// frida-server's default port on loopback; non-blocking connect with a 100 ms budget.
  static func fridaPortOpen() -> Bool {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return false }
    defer { close(fd) }
    let flags = fcntl(fd, F_GETFL, 0)
    _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = in_port_t(27042).bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let rc = withUnsafePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    if rc == 0 { return true }
    guard errno == EINPROGRESS else { return false }
    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
    guard poll(&pfd, 1, 100) > 0 else { return false }
    var soErr: Int32 = 0
    var len = socklen_t(MemoryLayout<Int32>.size)
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
    return soErr == 0
  }

  static func machineModel() -> String {
    var sys = utsname()
    uname(&sys)
    return withUnsafePointer(to: &sys.machine) {
      $0.withMemoryRebound(to: CChar.self, capacity: Int(_SYS_NAMELEN)) { String(cString: $0) }
    }
  }

  static var provisioningProfile: String? {
    guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
          let data = try? Data(contentsOf: url) else { return nil }
    // CMS envelope around an XML plist; the plist itself is plain ASCII inside.
    let s = String(decoding: data, as: UTF8.self)
    guard let start = s.range(of: "<?xml"), let end = s.range(of: "</plist>") else { return nil }
    return String(s[start.lowerBound..<end.upperBound])
  }

  static func teamIdentifier() -> String? {
    guard let xml = provisioningProfile, let data = xml.data(using: .utf8),
          let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else { return nil }
    return (plist["TeamIdentifier"] as? [String])?.first
  }

  /// "development" (Xcode/ad-hoc profile embedded), "testflight" (sandbox receipt) or "app_store".
  static func installer() -> String? {
    #if targetEnvironment(simulator)
      return "simulator"
    #else
      if provisioningProfile != nil { return "development" }
      if Bundle.main.appStoreReceiptURL?.lastPathComponent == "sandboxReceipt" { return "testflight" }
      return "app_store"
    #endif
  }

  /// iOS has no APK signing digest; the closest stable identity is "<TeamID>.<bundle id>" (the App Attest
  /// App ID). App Store builds have no embedded profile, so the server relies on App Attest there ("").
  static func signatureSha256() -> String {
    guard let team = teamIdentifier(), let bundle = Bundle.main.bundleIdentifier else { return "" }
    return SHA256.hash(data: Data("\(team).\(bundle)".utf8)).map { String(format: "%02x", $0) }.joined()
  }

  // MARK: App Attest

  static let attestKeyIdItem = "qp_appattest_key_id"
  static let attestDoneItem = "qp_appattest_attested"

  static func resetAppAttest() {
    QPSecureStore.delete(attestKeyIdItem)
    QPSecureStore.delete(attestDoneItem)
  }

  /// First call after enrolment: an ATTESTATION object (CBOR, x5c to Apple's App Attest root) for a fresh
  /// App Attest key. Later calls: an ASSERTION with that key (counter-protected). In both cases
  /// clientDataHash = SHA-256(UTF-8 bytes of requestHashHex), so the token is bound to this one request.
  /// Simulator / unsupported devices: the SANDBOX token (see sandboxToken) - the server's sandbox verifier
  /// accepts it only in MOBILE_ATTESTATION=sandbox and never gives it more than the "basic" verdict.
  static func requestToken(requestHashHex: String, completion: @escaping QPCompletion) {
    let service = DCAppAttestService.shared
    guard service.isSupported else {
      completion(sandboxToken(requestHashHex: requestHashHex), nil)
      return
    }
    let clientDataHash = Data(SHA256.hash(data: Data(requestHashHex.utf8)))
    let keyId = (try? QPSecureStore.get(attestKeyIdItem, requireAuth: false, prompt: "")) ?? nil
    let attested = ((try? QPSecureStore.get(attestDoneItem, requireAuth: false, prompt: "")) ?? nil) == "1"

    if let keyId, attested {
      service.generateAssertion(keyId, clientDataHash: clientDataHash) { assertion, error in
        if let assertion {
          completion(["provider": "app_attest", "token": "assertion." + QPBase64.url(assertion), "keyId": keyId], nil)
        } else if let dc = error as? DCError, dc.code == .invalidKey {
          resetAppAttest() // key lost (device restore) -> attest a new one
          requestToken(requestHashHex: requestHashHex, completion: completion)
        } else {
          completion(nil, QPError.make("attest_failed", "App Attest assertion failed", underlying: error))
        }
      }
      return
    }

    let attest: (String) -> Void = { kid in
      service.attestKey(kid, clientDataHash: clientDataHash) { attestation, error in
        if let attestation {
          try? QPSecureStore.set(attestDoneItem, value: "1", requireAuth: false)
          completion(["provider": "app_attest", "token": "attestation." + QPBase64.url(attestation), "keyId": kid], nil)
        } else if let dc = error as? DCError, dc.code == .featureUnsupported {
          completion(sandboxToken(requestHashHex: requestHashHex), nil)
        } else {
          resetAppAttest()
          completion(nil, QPError.make("attest_failed", "App Attest attestation failed (retry later; Apple rate-limits attestations)", underlying: error))
        }
      }
    }
    if let keyId {
      attest(keyId)
    } else {
      service.generateKey { kid, error in
        guard let kid else {
          if let dc = error as? DCError, dc.code == .featureUnsupported {
            completion(sandboxToken(requestHashHex: requestHashHex), nil)
          } else {
            completion(nil, QPError.make("attest_failed", "App Attest key generation failed", underlying: error))
          }
          return
        }
        try? QPSecureStore.set(attestKeyIdItem, value: kid, requireAuth: false)
        attest(kid)
      }
    }
  }

  /// SANDBOX token (PROTOCOL.md §5): base64url(JSON {request_hash, package, signature_sha256, nonce, ts})
  /// + "." + base64url(DER ECDSA signature by qp_device_v1 over that base64url JSON string).
  /// NOTE: this layout must match the backend sandbox verifier (Mobile::Attestation); if the backend
  /// fork changes it, change it here and in the Android module together.
  static func sandboxToken(requestHashHex: String) -> Any {
    let nonce = (try? QPSecureStore.randomBytes(16)).map(QPBase64.url) ?? UUID().uuidString
    let body: [String: Any] = [
      "request_hash": requestHashHex,
      "package": Bundle.main.bundleIdentifier ?? "",
      "signature_sha256": signatureSha256(),
      "nonce": nonce,
      "ts": Int(Date().timeIntervalSince1970),
    ]
    let json = (try? JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])) ?? Data()
    let payload = QPBase64.url(json)
    let sig = (try? QPKeys.sign(alias: QPKeys.deviceAlias, payload: payload)) ?? ""
    return ["provider": "sandbox", "token": payload + "." + sig, "keyId": NSNull()]
  }
}
