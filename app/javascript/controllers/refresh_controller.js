import { Controller } from "@hotwired/stimulus"

// Re-load a <turbo-frame> every N seconds while the tab is visible (ops KPIs, POS status).
export default class extends Controller {
  static values = { every: { type: Number, default: 15 }, url: String }

  connect() {
    this.timer = setInterval(() => {
      if (document.hidden) return
      if (!this.element.src) this.element.src = this.urlValue || window.location.href
      else this.element.reload()
    }, this.everyValue * 1000)
  }
  disconnect() { clearInterval(this.timer) }
}
