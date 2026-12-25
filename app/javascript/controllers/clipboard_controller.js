import { Controller } from "@hotwired/stimulus"
// Copy / native share for links and keys. Announces the result for screen readers.
export default class extends Controller {
  static values = { text: String }
  async copy(e) {
    const btn = e?.currentTarget
    const label = btn?.querySelector(".lbl") || btn
    try { await navigator.clipboard.writeText(this.textValue); if (label) label.textContent = "Copied" }
    catch { if (label) label.textContent = "Copy failed" }
    if (navigator.vibrate && navigator.userActivation?.hasBeenActive) navigator.vibrate(8)
  }
  async share() {
    if (navigator.share) { try { await navigator.share({ url: this.textValue, title: "Pay me on QasidPay" }) } catch {} }
    else this.copy({ currentTarget: this.element.querySelector("[data-action*='clipboard#copy']") })
  }
}
