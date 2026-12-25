import { Controller } from "@hotwired/stimulus"
// Camera QR scanner using the browser's built-in BarcodeDetector (no library, no CDN).
export default class extends Controller {
  static targets = ["video", "status"]
  async connect() {
    if (!("BarcodeDetector" in window) || !navigator.mediaDevices) {
      this.statusTarget.textContent = "Camera scanning isn't supported in this browser — paste the link or @handle below."
      return
    }
    try {
      this.stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } })
      this.videoTarget.srcObject = this.stream
      await this.videoTarget.play()
      this.detector = new BarcodeDetector({ formats: ["qr_code"] })
      this.statusTarget.textContent = "Point at a QasidPay QR"
      this.tick()
    } catch { this.statusTarget.textContent = "Camera permission denied — paste the link or @handle below." }
  }
  disconnect() { this.stream?.getTracks().forEach(t => t.stop()); cancelAnimationFrame(this.raf) }
  async tick() {
    try {
      const [code] = await this.detector.detect(this.videoTarget)
      if (code) return this.open(code.rawValue)
    } catch {}
    this.raf = requestAnimationFrame(() => this.tick())
  }
  open(raw) {
    let url; try { url = new URL(raw) } catch { this.statusTarget.textContent = "Not a link"; return this.tick() }
    if (url.host !== location.host && url.hostname !== "localhost") { this.statusTarget.textContent = "Not a QasidPay code"; return this.tick() }
    if (navigator.vibrate && navigator.userActivation?.hasBeenActive) navigator.vibrate(30)
    Turbo.visit(url.pathname + url.search)
  }
}
