import { Controller } from "@hotwired/stimulus"

// Flash messages as toasts. Notices fade after 6 s (paused while hovered/focused);
// alerts stay until dismissed. show() is used by the live controller for pushed events.
export default class extends Controller {
  static targets = ["toast", "template"]

  toastTargetConnected(el) {
    if (el.dataset.sticky === "true") return
    let left = 6000, t0 = Date.now(), timer = setTimeout(() => this.dismiss(el), left)
    const pause = () => { clearTimeout(timer); left -= Date.now() - t0 }
    const resume = () => { t0 = Date.now(); timer = setTimeout(() => this.dismiss(el), Math.max(left, 1500)) }
    el.addEventListener("mouseenter", pause); el.addEventListener("mouseleave", resume)
    el.addEventListener("focusin", pause); el.addEventListener("focusout", resume)
  }

  close(e) { this.dismiss(e.currentTarget.closest(".toast")) }

  dismiss(el) {
    if (!el || el.classList.contains("out")) return
    el.classList.add("out")
    setTimeout(() => el.remove(), 240)
  }

  show(text, kind = "info") {
    const node = this.templateTarget.content.firstElementChild.cloneNode(true)
    node.classList.remove("info"); node.classList.add(kind)
    node.querySelector(".msg").textContent = text
    node.dataset.toastsTarget = "toast"
    this.element.append(node)
  }
}
