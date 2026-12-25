import { Controller } from "@hotwired/stimulus"

// Counts down to a deadline (FX quote, 3-D Secure code) and disables the submit
// button when it passes, so the customer never confirms a stale rate.
//   <div data-controller="countdown" data-countdown-until-value="<epoch seconds>">
//     <span data-countdown-target="label"></span> ... <button data-countdown-target="submit">
export default class extends Controller {
  static values = { until: Number }
  static targets = ["label", "submit"]

  connect() { this.tick(); this.timer = setInterval(() => this.tick(), 1000) }
  disconnect() { clearInterval(this.timer) }

  tick() {
    const left = Math.max(0, Math.round(this.untilValue - Date.now() / 1000))
    if (this.hasLabelTarget) this.labelTarget.textContent = left > 0 ? `${left}s left` : "expired - get a new quote"
    if (left === 0) {
      clearInterval(this.timer)
      this.submitTargets.forEach((b) => { b.disabled = true })
    }
  }
}
