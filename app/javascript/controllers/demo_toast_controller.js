import { Controller } from "@hotwired/stimulus"
// Styleguide only: fire a sample toast.
export default class extends Controller {
  static values = { text: String, kind: { type: String, default: "info" } }
  fire() {
    const t = this.application.getControllerForElementAndIdentifier(document.getElementById("toasts"), "toasts")
    t?.show(this.textValue, this.kindValue)
  }
}
