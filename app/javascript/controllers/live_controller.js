import { Controller } from "@hotwired/stimulus"

// Live updates over the existing Turbo Stream (Solid Cable) notification channel.
// When the server pushes a new notification we: show it as a toast, buzz the phone,
// and reload every <turbo-frame data-live-refresh> on the page (balance, activity,
// payment status). Money results are never guessed client-side: the frames re-render
// from the ledger.
export default class extends Controller {
  connect() {
    this.onStream = (e) => this.handle(e)
    document.addEventListener("turbo:before-stream-render", this.onStream)
  }
  disconnect() { document.removeEventListener("turbo:before-stream-render", this.onStream) }

  handle(event) {
    const stream = event.target
    if (stream.getAttribute("target") !== "notifications-list" || stream.getAttribute("action") !== "prepend") return
    const tpl = stream.querySelector("template")
    const title = tpl?.content?.querySelector("b")?.textContent?.trim()
    if (title) {
      const toasts = this.application.getControllerForElementAndIdentifier(document.getElementById("toasts"), "toasts")
      toasts?.show(title, "info")
    }
    if (navigator.vibrate && navigator.userActivation?.hasBeenActive) navigator.vibrate([18, 40, 18])
    clearTimeout(this.timer)
    this.timer = setTimeout(() => this.refreshFrames(), 400)
  }

  refreshFrames() {
    document.querySelectorAll("turbo-frame[data-live-refresh]").forEach((frame) => {
      if (!frame.src) frame.src = frame.dataset.liveRefresh || window.location.href
      else frame.reload()
    })
  }
}
