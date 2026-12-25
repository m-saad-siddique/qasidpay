import { Controller } from "@hotwired/stimulus"

// Command palette: ⌘K / Ctrl+K / "/" opens it anywhere.
// - fuzzy search over every page + action the user can reach (server sends the list)
// - understands short intents and turns them into pre-filled GET pages:
//     "send 500 to @bilal", "request 1200 from ayesha", "charge 350", "pay link 4500",
//     "convert 100 usd to pkr", "top up 5000", "withdraw 2000", "freeze card",
//     "dark mode" / "light mode" / "system theme", "sandbox" / "live", "sign out"
// Nothing here moves money: every money page still has its own confirm (+ step-up).
const AMT = "(?:rs\\.?\\s*)?([\\d][\\d,]*(?:\\.\\d{1,2})?)\\s*(?:rs|pkr)?"

export default class extends Controller {
  static targets = ["dialog", "input", "list"]
  static values = { commands: Array, context: Object }

  connect() {
    this.sprite = (document.querySelector("svg.i use")?.getAttribute("href") || "").split("#")[0]
    this.results = []
    this.index = 0
  }

  hotkey(e) {
    const typing = e.target.closest("input, textarea, select, [contenteditable]")
    if ((e.key === "k" || e.key === "K") && (e.metaKey || e.ctrlKey)) { e.preventDefault(); this.toggle() }
    else if (e.key === "/" && !typing && !this.dialogTarget.open) { e.preventDefault(); this.open() }
  }

  toggle() { this.dialogTarget.open ? this.close() : this.open() }

  open() {
    if (this.dialogTarget.open) return
    this.lastFocus = document.activeElement
    this.dialogTarget.showModal()
    this.inputTarget.value = ""
    this.filter()
    this.inputTarget.focus()
  }

  close() {
    this.dialogTarget.close()
    this.lastFocus?.focus?.()
  }

  backdrop(e) { if (e.target === this.dialogTarget) this.close() }

  nav(e) {
    if (e.key === "ArrowDown") { e.preventDefault(); this.move(1) }
    else if (e.key === "ArrowUp") { e.preventDefault(); this.move(-1) }
    else if (e.key === "Enter") { e.preventDefault(); this.run(this.results[this.index]) }
  }

  move(d) {
    if (!this.results.length) return
    this.index = (this.index + d + this.results.length) % this.results.length
    this.paintSelection()
  }

  filter() {
    const q = this.inputTarget.value.trim()
    const intents = this.intents(q)
    const matches = q ? this.search(q) : this.commandsValue.filter((c) => c.g === "Actions").slice(0, 8)
    this.results = [...intents, ...matches].slice(0, 40)
    this.index = 0
    this.render(q)
  }

  search(q) {
    const words = q.toLowerCase().split(/\s+/).filter(Boolean)
    return this.commandsValue
      .map((c) => {
        const hay = `${c.l} ${c.k || ""} ${c.h || ""} ${c.g}`.toLowerCase()
        if (!words.every((w) => hay.includes(w))) return null
        const label = c.l.toLowerCase()
        const score = (label.startsWith(words[0]) ? 3 : 0) + (label.includes(q.toLowerCase()) ? 2 : 0) + (c.g === "Actions" ? 1 : 0)
        return { ...c, score }
      })
      .filter(Boolean)
      .sort((a, b) => b.score - a.score)
  }

  // Natural-ish language -> one "do this" result on top.
  intents(raw) {
    const q = raw.toLowerCase().replace(/\s+/g, " ").trim()
    if (!q) return []
    const ctx = this.contextValue, u = ctx.urls || {}, out = []
    const amt = (s) => s && s.replace(/,/g, "")
    const fmt = (s) => "Rs " + Number(amt(s)).toLocaleString("en-PK", { maximumFractionDigits: 2 })
    const url = (base, params) => { const x = new URL(base, location.origin); Object.entries(params).forEach(([k, v]) => v && x.searchParams.set(k, v)); return x.pathname + x.search }
    let m
    if ((m = q.match(new RegExp(`^(?:send|pay|transfer|give)\\s+${AMT}(?:\\s+(?:to\\s+)?(@?[\\w.+@-]+))?$`)))) {
      const who = m[2] && (m[2].includes("@") || /^\+?\d{6,}$/.test(m[2]) ? m[2] : "@" + m[2])
      out.push({ g: "Do it", l: `Send ${fmt(m[1])}${who ? " to " + who : ""}`, h: "opens Send with this filled in — you still confirm", i: "send", u: url(u.send, { amount: amt(m[1]), to: who }), action: true })
    } else if ((m = q.match(new RegExp(`^(?:request|ask(?: for)?)\\s+${AMT}(?:\\s+from\\s+(@?[\\w.+@-]+))?$`)))) {
      const who = m[2] && (m[2].startsWith("@") ? m[2] : "@" + m[2])
      out.push({ g: "Do it", l: `Request ${fmt(m[1])}${who ? " from " + who : ""}`, i: "receive", u: url(u.request, { amount: amt(m[1]), from: who }), action: true })
    } else if (ctx.merchant && (m = q.match(new RegExp(`^(?:charge|sell|bill)\\s+${AMT}$`)))) {
      out.push({ g: "Do it", l: `Charge ${fmt(m[1])} at the counter`, h: "shows a QR with the amount locked", i: "pos", u: url(u.pos, { amount: amt(m[1]) }), action: true })
    } else if (ctx.merchant && (m = q.match(new RegExp(`^(?:new )?(?:pay(?:ment)? ?link|link)(?:\\s+(?:for\\s+)?${AMT})?$`)))) {
      out.push({ g: "Do it", l: m[1] ? `New payment link for ${fmt(m[1])}` : "New payment link", i: "link", u: url(u.links, { amount: amt(m[1]) }), action: true })
    } else if ((m = q.match(/^(?:convert|exchange|fx)\s+([\d][\d,]*(?:\.\d+)?)\s*([a-z]{3})?(?:\s+(?:to|into)\s+([a-z]{3}))?$/))) {
      out.push({ g: "Do it", l: `Convert ${m[1]} ${(m[2] || "pkr").toUpperCase()} → ${(m[3] || "usd").toUpperCase()}`, i: "exchange", u: url(u.fx, { amount: amt(m[1]), sell: (m[2] || "pkr").toUpperCase(), buy: (m[3] || "usd").toUpperCase() }), action: true })
    } else if ((m = q.match(new RegExp(`^(?:top ?up|add(?: money)?|deposit)\\s+${AMT}$`)))) {
      out.push({ g: "Do it", l: `Add ${fmt(m[1])} from your bank`, i: "plus", u: url(u.topup, { amount: amt(m[1]) }), action: true })
    } else if ((m = q.match(new RegExp(`^(?:withdraw|cash ?out)\\s+${AMT}$`)))) {
      out.push({ g: "Do it", l: `Withdraw ${fmt(m[1])} to your bank`, i: "upload", u: url(u.withdraw, { amount: amt(m[1]) }), action: true })
    } else if (/^(?:freeze|unfreeze|lock|unlock|block)( my)? card$/.test(q)) {
      out.push({ g: "Do it", l: "Freeze or unfreeze your card", h: "one tap on the Cards page", i: "snowflake", u: u.card + "#freeze", action: true })
    }
    if (/^(dark|night)( mode| theme)?$/.test(q)) out.push({ g: "Do it", l: "Switch to dark theme", i: "moon", run: () => this.theme("dark") })
    if (/^(light|day)( mode| theme)?$/.test(q)) out.push({ g: "Do it", l: "Switch to light theme", i: "sun", run: () => this.theme("light") })
    if (/^(system|auto)( mode| theme)?$/.test(q)) out.push({ g: "Do it", l: "Follow the system theme", i: "monitor", run: () => this.theme("system") })
    if (/^(sandbox|test)( mode| book)?$/.test(q) && ctx.mode !== "test") out.push({ g: "Do it", l: "Switch to the sandbox book", i: "flask", run: () => this.mode("test") })
    if (/^live( mode| book)?$/.test(q) && ctx.mode !== "live") out.push({ g: "Do it", l: "Switch to the live book", i: "live", run: () => this.mode("live") })
    if (/^(sign|log) ?out$/.test(q)) out.push({ g: "Do it", l: "Sign out", i: "logout", run: () => document.querySelector("form[action='/session'] button")?.click() })
    return out
  }

  theme(t) {
    const c = this.application.getControllerForElementAndIdentifier(document.body, "theme")
    c?.set(t)
  }

  mode(m) { document.querySelector(`.seg.mode button[value='${m}']`)?.click() }

  run(item) {
    if (!item) return
    this.close()
    if (item.run) return item.run()
    window.Turbo ? window.Turbo.visit(item.u) : (window.location.href = item.u)
  }

  render(q) {
    const list = this.listTarget
    list.replaceChildren()
    if (!this.results.length) {
      const li = document.createElement("li"); li.className = "pal-empty"; li.textContent = `Nothing matches “${q}”. Try “send 500 to @name”.`
      list.append(li); return
    }
    let group = null
    this.results.forEach((r, i) => {
      if (r.g !== group) {
        group = r.g
        const h = document.createElement("li"); h.className = "pal-group"; h.setAttribute("role", "presentation"); h.textContent = group
        list.append(h)
      }
      const li = document.createElement("li")
      li.className = "pal-item" + (r.action || r.run ? " action" : "")
      li.id = `pal-${i}`
      li.setAttribute("role", "option")
      li.innerHTML = `<span class="ic"><svg class="i" aria-hidden="true"><use href="${this.sprite}#${r.i || "arrow-right"}"></use></svg></span><span class="lbl"></span>`
      const lbl = li.querySelector(".lbl")
      lbl.textContent = r.l
      if (r.h) { const s = document.createElement("small"); s.textContent = r.h; lbl.append(s) }
      li.addEventListener("mousemove", () => { if (this.index !== i) { this.index = i; this.paintSelection() } })
      li.addEventListener("click", () => this.run(r))
      list.append(li)
    })
    this.paintSelection()
  }

  paintSelection() {
    this.listTarget.querySelectorAll(".pal-item").forEach((el) => {
      const on = el.id === `pal-${this.index}`
      el.setAttribute("aria-selected", on)
      if (on) { el.scrollIntoView({ block: "nearest" }); this.inputTarget.setAttribute("aria-activedescendant", el.id) }
    })
  }
}
