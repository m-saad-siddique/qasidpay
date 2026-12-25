import { Controller } from "@hotwired/stimulus"

// Scroll-snap carousel (balance per currency). Native swipe/scroll; dots + arrow keys.
// Slides can arrive later (lazy turbo-frame) - dots are rebuilt when they do.
export default class extends Controller {
  static targets = ["track", "dots"]

  connect() {
    this.onScroll = () => { cancelAnimationFrame(this.raf); this.raf = requestAnimationFrame(() => this.paint()) }
    this.trackTarget.addEventListener("scroll", this.onScroll, { passive: true })
    this.mo = new MutationObserver(() => this.build())
    this.mo.observe(this.trackTarget, { childList: true, subtree: true })
    this.build()
  }
  disconnect() { this.mo?.disconnect(); this.trackTarget.removeEventListener("scroll", this.onScroll) }

  get slides() { return [...this.trackTarget.querySelectorAll(".slide")] }

  build() {
    if (!this.hasDotsTarget) return
    const n = this.slides.length
    this.dotsTarget.hidden = n < 2
    if (this.dotsTarget.children.length === n) return this.paint()
    this.dotsTarget.replaceChildren(...this.slides.map((s, i) => {
      const b = document.createElement("button")
      b.type = "button"
      b.setAttribute("aria-label", `Show ${s.dataset.name || "slide " + (i + 1)}`)
      b.addEventListener("click", () => this.go(i))
      return b
    }))
    this.paint()
  }

  key(e) {
    if (e.key === "ArrowRight") { this.go(this.current() + 1); e.preventDefault() }
    if (e.key === "ArrowLeft") { this.go(this.current() - 1); e.preventDefault() }
  }

  current() { return Math.round(this.trackTarget.scrollLeft / Math.max(1, this.trackTarget.clientWidth)) }

  go(i) {
    const s = this.slides[Math.max(0, Math.min(i, this.slides.length - 1))]
    if (s) this.trackTarget.scrollTo({ left: s.offsetLeft - this.trackTarget.offsetLeft, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" })
  }

  paint() {
    if (!this.hasDotsTarget) return
    const c = this.current()
    ;[...this.dotsTarget.children].forEach((b, i) => b.setAttribute("aria-current", i === c ? "true" : "false"))
    this.slides.forEach((s, i) => s.setAttribute("aria-hidden", i === c ? "false" : "true"))
  }
}
