import { Controller } from "@hotwired/stimulus"

// Hold-to-confirm for large payments (>= threshold): press and hold the button ~0.9 s.
// Accessible alternative: keyboard/switch users (Enter/Space) and anyone who just taps
// get a confirm sheet (<dialog>) with a normal "Confirm" button. Below the threshold the
// button behaves normally. Only gates the click; webauthn#stepUp still runs on submit.
export default class extends Controller {
  static targets = ["button", "dialog", "summary"]
  static values = { threshold: Number, duration: { type: Number, default: 900 } }

  get amountMinor() {
    const input = this.element.querySelector("[name=amount]")
    const n = parseFloat((input?.value || "").replace(/,/g, ""))
    return isFinite(n) ? Math.round(n * 100) : 0
  }
  get big() { return this.amountMinor >= this.thresholdValue }

  sync() {
    const b = this.buttonTarget
    b.classList.toggle("hold", this.big)
    if (this.big) b.setAttribute("aria-describedby", this.holdHintId())
    else b.removeAttribute("aria-describedby")
  }

  holdHintId() {
    let h = this.element.querySelector(".hold-hint")
    if (!h) { h = document.createElement("p"); h.className = "hint center hold-hint"; h.id = "hold-hint-" + Math.random().toString(36).slice(2, 7); this.buttonTarget.after(h) }
    h.textContent = "Large payment: press and hold to confirm, or tap for a confirm step."
    h.hidden = !this.big
    return h.id
  }

  down(e) {
    if (!this.big || e.button > 0) return
    e.preventDefault()
    this.held = false
    this.buttonTarget.classList.add("holding")
    if (navigator.vibrate && navigator.userActivation?.hasBeenActive) navigator.vibrate(10)
    this.timer = setTimeout(() => { this.held = true; this.buttonTarget.classList.remove("holding"); this.submit() }, this.durationValue)
  }

  up() {
    if (!this.big) return
    clearTimeout(this.timer)
    this.buttonTarget.classList.remove("holding")
  }

  click(e) {
    if (!this.big) return            // normal submit
    e.preventDefault()
    if (this.held) { this.held = false; return }   // the release after a completed hold
    this.openSheet()
  }

  openSheet() {
    if (!this.hasDialogTarget) return this.submit()
    const label = this.buttonTarget.value || this.buttonTarget.textContent
    if (this.hasSummaryTarget) this.summaryTarget.textContent = label.trim() + "?"
    this.dialogTarget.showModal()
  }

  confirm() { this.dialogTarget?.close(); this.submit() }
  cancel() { this.dialogTarget?.close(); this.buttonTarget.focus() }

  submit() {
    if (navigator.vibrate && navigator.userActivation?.hasBeenActive) navigator.vibrate([12, 30, 24])
    this.element.requestSubmit(this.buttonTarget)
  }
}
