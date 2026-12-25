import { Controller } from "@hotwired/stimulus"

// W8 bots: solves the server's proof-of-work challenge (Hashcash-style) with Web Crypto.
// Find a nonce so that SHA-256("<challenge>:<nonce>") starts with `bits` zero bits.
// Starts solving as soon as the form appears, so a person rarely waits; if they submit
// first, the submit is held until the answer is ready. The server re-checks everything
// (signature, expiry, difficulty, single use) - this is only the worker.
export default class extends Controller {
  static targets = ["nonce", "status"]
  static values = { challenge: String, bits: Number }

  connect() {
    this.form = this.element.closest("form")
    this.onSubmit = this.submit.bind(this)
    this.form?.addEventListener("submit", this.onSubmit, true)
    this.started = performance.now()
    this.work = this.solve()
  }

  disconnect() {
    this.cancelled = true
    this.form?.removeEventListener("submit", this.onSubmit, true)
  }

  async submit(event) {
    if (this.nonceTarget.value) return
    event.preventDefault()
    event.stopImmediatePropagation()
    if (this.hasStatusTarget) this.statusTarget.textContent = "Checking this browser… (a few seconds)"
    await this.work
    if (this.nonceTarget.value) this.form.requestSubmit(event.submitter || undefined)
  }

  async solve() {
    if (!window.crypto?.subtle) return
    const enc = new TextEncoder()
    const prefix = this.challengeValue + ":"
    const bits = this.bitsValue
    const batch = 512
    for (let n = 0; !this.cancelled; n += batch) {
      const jobs = []
      for (let i = 0; i < batch; i++) jobs.push(crypto.subtle.digest("SHA-256", enc.encode(prefix + (n + i))))
      const hashes = await Promise.all(jobs)
      for (let i = 0; i < batch; i++) {
        if (zeroBits(new Uint8Array(hashes[i])) >= bits) {
          this.nonceTarget.value = String(n + i)
          if (this.hasStatusTarget) this.statusTarget.textContent = ""
          return
        }
      }
    }
  }
}

function zeroBits(bytes) {
  let n = 0
  for (const b of bytes) {
    if (b === 0) { n += 8; continue }
    return n + Math.clz32(b) - 24
  }
  return n
}
