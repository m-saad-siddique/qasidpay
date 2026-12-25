import { Controller } from "@hotwired/stimulus"

// Passkeys (WebAuthn L3). Three jobs:
//   register  - Security page: create a passkey for this account
//   login     - Sign-in page: sign in with a passkey (discoverable credential)
//   stepUp    - money forms: approve THIS amount + payee with a passkey, then submit
// The server keeps every challenge; this file only shuttles JSON to the browser API.
export default class extends Controller {
  static values = { enabled: { type: Boolean, default: true }, optionsUrl: String, verifyUrl: String, purpose: String, target: String, targetField: String, threshold: Number }
  static targets = ["status", "nickname"]

  connect() {
    if (!window.PublicKeyCredential) this.say("This browser does not support passkeys.")
  }

  async register(event) {
    event.preventDefault()
    await this.run(async () => {
      const options = await this.post(this.optionsUrlValue, {})
      const cred = await navigator.credentials.create({ publicKey: creationOptions(options) })
      const nickname = this.hasNicknameTarget ? this.nicknameTarget.value : ""
      await this.post(this.verifyUrlValue, { credential: toJSON(cred), nickname })
      this.say("Passkey added ✓")
      window.location.reload()
    })
  }

  async login(event) {
    event.preventDefault()
    await this.run(async () => {
      const options = await this.post(this.optionsUrlValue, {})
      const cred = await navigator.credentials.get({ publicKey: requestOptions(options) })
      const res = await this.post(this.verifyUrlValue, { credential: toJSON(cred) })
      window.location.assign(res.redirect || "/wallet")
    })
  }

  async stepUp(event) {
    if (!this.enabledValue) return                                  // no passkey on this account: TOTP path
    if (this.approved) { this.approved = false; return }           // our own re-submit after approval
    const form = this.element.closest("form") || this.element
    const amount = (form.querySelector("[name=amount]") || {}).value || ""
    const rupees = parseFloat(amount.replace(/,/g, ""))
    if (!(rupees * 100 > this.thresholdValue)) return            // small amount: no step-up, submit normally
    const totp = form.querySelector("[name=totp_code]")
    if (totp && totp.value.trim().length === 6) return            // the user typed a TOTP code instead
    event.preventDefault()
    // targetField may list several fields ("beneficiary recipient"): the first one filled in is the payee
    const fieldValue = this.targetFieldValue.split(/\s+/).filter(Boolean).map((n) => (form.querySelector(`[name=${n}]`) || {}).value || "").find((v) => v.trim()) || ""
    const target = this.targetValue || fieldValue
    await this.run(async () => {
      const options = await this.post(this.optionsUrlValue, {})
      const cred = await navigator.credentials.get({ publicKey: requestOptions(options) })
      await this.post(this.verifyUrlValue, { credential: toJSON(cred), purpose: this.purposeValue, amount, target })
      this.say("Approved with passkey ✓")
      this.approved = true
      form.requestSubmit()
    })
  }

  // ---- helpers ----
  async run(fn) {
    try { this.say("Waiting for your passkey…"); await fn() }
    catch (e) { this.say(e.name === "NotAllowedError" ? "Cancelled." : (e.message || "Passkey failed.")) }
  }

  async post(url, body) {
    const res = await fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "Accept": "application/json", "X-CSRF-Token": csrf() },
      body: JSON.stringify(body)
    })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`)
    return data
  }

  say(text) { if (this.hasStatusTarget) this.statusTarget.textContent = text }
}

const csrf = () => (document.querySelector("meta[name=csrf-token]") || {}).content || ""

function b64urlToBuf(s) {
  const pad = "=".repeat((4 - (s.length % 4)) % 4)
  const bin = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"))
  return Uint8Array.from(bin, c => c.charCodeAt(0)).buffer
}
function bufToB64url(buf) {
  let bin = ""
  new Uint8Array(buf).forEach(b => { bin += String.fromCharCode(b) })
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function creationOptions(o) {
  if (PublicKeyCredential.parseCreationOptionsFromJSON) return PublicKeyCredential.parseCreationOptionsFromJSON(o)
  return { ...o, challenge: b64urlToBuf(o.challenge), user: { ...o.user, id: b64urlToBuf(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map(c => ({ ...c, id: b64urlToBuf(c.id) })) }
}
function requestOptions(o) {
  if (PublicKeyCredential.parseRequestOptionsFromJSON) return PublicKeyCredential.parseRequestOptionsFromJSON(o)
  return { ...o, challenge: b64urlToBuf(o.challenge), allowCredentials: (o.allowCredentials || []).map(c => ({ ...c, id: b64urlToBuf(c.id) })) }
}
function toJSON(cred) {
  if (typeof cred.toJSON === "function") return cred.toJSON()
  const r = cred.response, out = { clientDataJSON: bufToB64url(r.clientDataJSON) }
  if (r.attestationObject) { out.attestationObject = bufToB64url(r.attestationObject); out.transports = r.getTransports ? r.getTransports() : [] }
  if (r.authenticatorData) { out.authenticatorData = bufToB64url(r.authenticatorData); out.signature = bufToB64url(r.signature); if (r.userHandle) out.userHandle = bufToB64url(r.userHandle) }
  return { id: cred.id, rawId: bufToB64url(cred.rawId), type: cred.type, response: out,
    authenticatorAttachment: cred.authenticatorAttachment || null, clientExtensionResults: cred.getClientExtensionResults() }
}
