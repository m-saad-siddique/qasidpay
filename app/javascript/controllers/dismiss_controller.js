import { Controller } from "@hotwired/stimulus"

// Closes a <details> menu on outside click or Escape and returns focus to its summary.
export default class extends Controller {
  connect() {
    this.onClick = (e) => { if (this.element.open && !this.element.contains(e.target)) this.element.open = false }
    this.onKey = (e) => { if (e.key === "Escape" && this.element.open) { this.element.open = false; this.element.querySelector("summary")?.focus() } }
    document.addEventListener("click", this.onClick)
    document.addEventListener("keydown", this.onKey)
  }
  disconnect() {
    document.removeEventListener("click", this.onClick)
    document.removeEventListener("keydown", this.onKey)
  }
}
