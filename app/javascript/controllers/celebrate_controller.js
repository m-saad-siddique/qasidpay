import { Controller } from "@hotwired/stimulus"

// Success moment: confetti-lite (pure CSS pieces) + a short haptic buzz, once per receipt
// (sessionStorage), never on a revisit. Reduced-motion users get the tick only.
export default class extends Controller {
  static values = { key: String }

  connect() {
    const key = "celebrated:" + (this.keyValue || location.pathname)
    if (sessionStorage.getItem(key)) return
    sessionStorage.setItem(key, "1")
    if (navigator.vibrate && navigator.userActivation?.hasBeenActive) navigator.vibrate([20, 50, 30])
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return
    const c = document.createElement("div")
    c.className = "confetti"
    c.setAttribute("aria-hidden", "true")
    for (let i = 0; i < 12; i++) c.append(document.createElement("i"))
    this.element.append(c)
    setTimeout(() => c.remove(), 2400)
  }
}
