import { Controller } from "@hotwired/stimulus"

// On-screen amount keypad for phones (Cash App style). Shown by CSS only on coarse
// pointers; there the input gets inputmode="none" so the system keyboard stays away.
// Desktop users simply type. Dispatches "input" so amount_controller re-validates.
export default class extends Controller {
  static targets = ["input"]

  connect() {
    this.coarse = matchMedia("(max-width: 860px) and ((pointer: coarse) or (hover: none))").matches
    if (this.coarse && this.hasInputTarget) { this.inputTarget.setAttribute("inputmode", "none"); this.inputTarget.readOnly = false }
    this.element.classList.add("has-keypad")
  }

  press(e) {
    const k = e.currentTarget.dataset.key
    let v = this.inputTarget.value.replace(/,/g, "")
    if (k === "back") v = v.slice(0, -1)
    else if (k === ".") { if (!v.includes(".")) v = (v || "0") + "." }
    else {
      if (/\.\d{2}$/.test(v)) return this.buzz(true)        // max 2 decimals (paisa)
      if (v.replace(".", "").length >= 9) return this.buzz(true)
      v = v === "0" ? k : v + k
    }
    this.inputTarget.value = this.group(v)
    this.inputTarget.dispatchEvent(new Event("input", { bubbles: true }))
    this.buzz()
  }

  group(v) {
    const [i, d] = v.split(".")
    const g = i ? Number(i).toLocaleString("en-PK") : ""
    return d !== undefined ? `${g || "0"}.${d}` : g
  }

  buzz(bad = false) { if (navigator.vibrate && navigator.userActivation?.hasBeenActive) navigator.vibrate(bad ? [8, 30, 8] : 6) }
}
