import { Controller } from "@hotwired/stimulus"
// Native <dialog> modal / bottom sheet: focus trap, Esc and backdrop close come from the browser.
export default class extends Controller {
  static targets = ["dialog"]
  open() { this.dialogTarget.showModal() }
  close() { this.dialogTarget.close() }
  backdrop(e) { if (e.target === this.dialogTarget) this.close() }
}
