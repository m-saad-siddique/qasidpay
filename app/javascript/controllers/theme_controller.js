import { Controller } from "@hotwired/stimulus"

// Light / dark / system. The choice lives in a cookie so the server renders
// <html data-theme> on the next page (no flash of the wrong theme, no inline script).
const ORDER = ["system", "light", "dark"]
const ICON = { system: "monitor", light: "sun", dark: "moon" }

export default class extends Controller {
  static targets = ["label"]

  connect() { this.render() }
  labelTargetConnected() { this.render() }

  get current() { return document.documentElement.dataset.theme || "system" }

  cycle() { this.set(ORDER[(ORDER.indexOf(this.current) + 1) % ORDER.length]) }

  set(theme) {
    const root = document.documentElement
    if (theme === "system") {
      delete root.dataset.theme
      document.cookie = "theme=; path=/; max-age=0; samesite=lax; secure"
    } else {
      root.dataset.theme = theme
      document.cookie = `theme=${theme}; path=/; max-age=31536000; samesite=lax; secure`
    }
    this.render()
    this.dispatch("changed", { detail: { theme } })
  }

  render() {
    const t = this.current
    this.labelTargets.forEach((el) => {
      const span = el.querySelector("span")
      if (span) span.textContent = `Theme: ${t}`
      const use = el.querySelector("use")
      if (use) use.setAttribute("href", use.getAttribute("href").replace(/#.*$/, "#" + ICON[t]))
      el.setAttribute("aria-label", `Theme: ${t}. Activate to change.`)
    })
  }
}
