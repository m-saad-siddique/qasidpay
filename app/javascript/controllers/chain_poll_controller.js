import { Controller } from "@hotwired/stimulus"

// Public QasidChain explorer: every 2 s ask "what is new after block N / tx M?"
// and apply the returned <turbo-stream> actions. Pauses while the tab is hidden.
export default class extends Controller {
  static values = { url: String, interval: { type: Number, default: 2000 } }

  connect() {
    this.busy = false
    this.timer = setInterval(() => this.poll(), this.intervalValue)
  }

  disconnect() { clearInterval(this.timer) }

  async poll() {
    if (this.busy || document.hidden) return
    const cursor = document.getElementById("chain-cursor")
    if (!cursor) return
    this.busy = true
    try {
      const url = new URL(this.urlValue, window.location.origin)
      url.searchParams.set("after", cursor.dataset.after || "0")
      url.searchParams.set("tx_after", cursor.dataset.txAfter || "0")
      const r = await fetch(url, { headers: { Accept: "text/vnd.turbo-stream.html" }, credentials: "same-origin" })
      if (r.ok) window.Turbo.renderStreamMessage(await r.text())
    } catch (_) {
      // network blip: try again next tick
    } finally {
      this.busy = false
    }
  }
}
