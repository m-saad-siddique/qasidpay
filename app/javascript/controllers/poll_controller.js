import { Controller } from "@hotwired/stimulus"
// POS screen: poll the payment status (works behind any proxy) until paid, then turn
// green, buzz, and announce it (aria-live) - pending first, confirmed only from the server.
export default class extends Controller {
  static values = { url: String }
  static targets = ["status"]
  connect() { this.timer = setInterval(() => this.check(), 1500) }
  disconnect() { clearInterval(this.timer) }
  async check() {
    if (document.hidden) return
    const r = await fetch(this.urlValue, { headers: { Accept: "application/json" } }).catch(() => null)
    if (!r || !r.ok) return
    const j = await r.json()
    if (j.paid) {
      clearInterval(this.timer)
      this.element.classList.add("paid")
      if (this.hasStatusTarget) this.statusTarget.textContent = "Paid. Payment confirmed by the ledger."
      if (navigator.vibrate && navigator.userActivation?.hasBeenActive) navigator.vibrate([20, 50, 30])
    }
  }
}
