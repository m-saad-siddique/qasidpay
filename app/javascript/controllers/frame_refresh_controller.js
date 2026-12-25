import { Controller } from "@hotwired/stimulus"

// Re-load a <turbo-frame> every second until the server renders it final
// (the final version no longer carries this controller). Gives up after 30 s.
export default class extends Controller {
  static values = { url: String }

  connect() {
    this.tries = 0
    this.timer = setInterval(() => {
      if (++this.tries > 30) return clearInterval(this.timer)
      this.element.src = `${this.urlValue}?t=${Date.now()}`
    }, 1000)
  }

  disconnect() { clearInterval(this.timer) }
}
