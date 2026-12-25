import { Controller } from "@hotwired/stimulus"

// W6: registers the service worker (app/views/pwa/service-worker.js). It never caches money
// pages or API responses - only an offline page - so it is safe to install on every page.
export default class extends Controller {
  connect() {
    if (!("serviceWorker" in navigator) || window.__qpSw) return
    window.__qpSw = true
    navigator.serviceWorker.register("/service-worker.js", { scope: "/" }).catch(() => {})
  }
}
