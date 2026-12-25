import { Controller } from "@hotwired/stimulus"

// Keeps live lists short: when Turbo Streams prepend new blocks / txs, drop the
// oldest rows beyond data-keep so the page never grows without bound.
export default class extends Controller {
  static targets = ["list"]

  connect() {
    this.observer = new MutationObserver(() => this.trim())
    this.listTargets.forEach((el) => this.observer.observe(el, { childList: true }))
  }

  disconnect() { this.observer?.disconnect() }

  trim() {
    this.listTargets.forEach((el) => {
      const keep = parseInt(el.dataset.keep || "15", 10)
      while (el.children.length > keep) el.lastElementChild.remove()
    })
  }
}
