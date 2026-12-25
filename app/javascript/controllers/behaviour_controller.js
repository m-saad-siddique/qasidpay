import { Controller } from "@hotwired/stimulus"

// W8 bots: a small, privacy-light summary of HOW a money form was filled, posted as a
// hint in a hidden field ("bh"). No key values, no mouse paths: counts and timings only.
//   t   ms from page load to submit          k   keystrokes      p  paste events
//   km  mean ms between keystrokes           ks  their std dev   pm pointer moves
//   wd  navigator.webdriver (automation flag)  f  focus changes
// The server treats it as a HINT (a few risk points at most, never enough alone):
// a script can fake every number here. Server-side signals decide (BehaviourRisk).
export default class extends Controller {
  static targets = ["field"]

  connect() {
    this.t0 = performance.now()
    this.keys = []
    this.paste = 0
    this.moves = 0
    this.focus = 0
    this.onKey = () => this.keys.push(performance.now())
    this.onPaste = () => this.paste++
    this.onMove = () => this.moves++
    this.onFocus = () => this.focus++
    this.onSubmit = () => this.write()
    this.element.addEventListener("keydown", this.onKey)
    this.element.addEventListener("paste", this.onPaste)
    this.element.addEventListener("pointermove", this.onMove, { passive: true })
    this.element.addEventListener("focusin", this.onFocus)
    this.element.addEventListener("submit", this.onSubmit, true)
  }

  disconnect() {
    this.element.removeEventListener("keydown", this.onKey)
    this.element.removeEventListener("paste", this.onPaste)
    this.element.removeEventListener("pointermove", this.onMove)
    this.element.removeEventListener("focusin", this.onFocus)
    this.element.removeEventListener("submit", this.onSubmit, true)
  }

  write() {
    const gaps = this.keys.slice(1).map((t, i) => t - this.keys[i]).filter((g) => g < 5000)
    const mean = gaps.length ? gaps.reduce((a, b) => a + b, 0) / gaps.length : 0
    const sd = gaps.length ? Math.sqrt(gaps.reduce((a, g) => a + (g - mean) ** 2, 0) / gaps.length) : 0
    const hint = { t: Math.round(performance.now() - this.t0), k: this.keys.length, km: Math.round(mean), ks: Math.round(sd),
                   p: this.paste, pm: Math.min(this.moves, 9999), f: this.focus, wd: navigator.webdriver ? 1 : 0 }
    this.fieldTarget.value = JSON.stringify(hint)
  }
}
