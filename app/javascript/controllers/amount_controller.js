import { Controller } from "@hotwired/stimulus"

// Big amount entry. Quick-amount chips, live button label that names the outcome
// ("Send Rs 1,000 to Ayesha"), and inline validation: empty, too many decimals, or
// more than the available balance (a hint only - the ledger decides for real).
export default class extends Controller {
  static targets = ["input", "button", "message"]
  static values = { verb: String, to: String, toField: String, max: Number, min: { type: Number, default: 0 } }

  connect() {
    this.update()
    // "Send Rs 500 to @bilal": follow the recipient field when the form has one
    this.toInput = this.toFieldValue ? this.element.querySelector(`[name=${this.toFieldValue}]`) : null
    this.toInput?.addEventListener("input", () => this.update())
    if (this.toInput) this.update()
  }

  get recipient() { return this.toValue || (this.toInput?.value || "").trim() }

  pick(e) {
    this.inputTarget.value = Number(e.params.amount).toLocaleString("en-PK")
    this.update()
    if (navigator.vibrate && navigator.userActivation?.hasBeenActive) navigator.vibrate(6)
    if (this.hasButtonTarget) this.buttonTarget.focus()
  }

  update() {
    // size the big input to its content so the "Rs" prefix hugs the number (Safari has no field-sizing)
    if (!CSS.supports("field-sizing", "content")) this.inputTarget.size = Math.max(1, (this.inputTarget.value || this.inputTarget.placeholder || "0").length)
    const raw = (this.inputTarget.value || "").replace(/,/g, "").trim()
    const n = parseFloat(raw)
    let msg = "", bad = false
    const valid = raw !== "" && /^\d+(\.\d{1,2})?$/.test(raw) && n > 0
    if (raw && !valid) { msg = "Use numbers, up to 2 decimals (paisa)."; bad = true }
    else if (valid && this.hasMaxValue && this.maxValue > 0 && Math.round(n * 100) > this.maxValue) {
      msg = `More than your available Rs ${(this.maxValue / 100).toLocaleString("en-PK", { maximumFractionDigits: 2 })}.`; bad = true
    }
    const amt = valid ? "Rs " + n.toLocaleString("en-PK", { maximumFractionDigits: 2 }) : ""
    if (this.hasButtonTarget) {
      const label = [this.verbValue, amt, amt && this.recipient ? "to " + this.recipient : ""].filter(Boolean).join(" ")
      if (this.buttonTarget.tagName === "INPUT") this.buttonTarget.value = label
      else this.buttonTarget.querySelector(".lbl") ? (this.buttonTarget.querySelector(".lbl").textContent = label) : (this.buttonTarget.textContent = label)
      this.buttonTarget.disabled = !valid || bad
    }
    this.inputTarget.setAttribute("aria-invalid", bad ? "true" : "false")
    if (this.hasMessageTarget) { this.messageTarget.textContent = msg; this.messageTarget.classList.toggle("bad", bad) }
    this.dispatch("changed", { detail: { minor: valid ? Math.round(n * 100) : 0 } })
  }
}
