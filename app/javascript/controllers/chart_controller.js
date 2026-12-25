import { Controller } from "@hotwired/stimulus"

// Tiny SVG charts, no library, CSP-safe (SVG attributes + classes only).
//   <div class="chart-box" data-controller="chart" data-chart-kind-value="bar|area|spark|donut|gauge|heat"
//        data-chart-data-value='[{"l":"Mon","v":1200,"h":"hint"}]' data-chart-format-value="rs|pct|int">
//     <table class="...">…the same numbers for screen readers…</table>
//   </div>
// The box has a fixed aspect ratio, so drawing never shifts the layout (CLS 0).
// Points are focusable (Tab / arrow keys) and show the same tooltip as on hover.
const NS = "http://www.w3.org/2000/svg"

export default class extends Controller {
  static values = { kind: String, data: Array, format: { type: String, default: "int" }, options: Object }

  connect() {
    this.draw()
    this.ro = new ResizeObserver(() => { cancelAnimationFrame(this.raf); this.raf = requestAnimationFrame(() => this.draw()) })
    this.ro.observe(this.element)
  }
  disconnect() { this.ro?.disconnect() }

  // ---------- helpers ----------
  el(name, attrs = {}, parent) {
    const n = document.createElementNS(NS, name)
    for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) n.setAttribute(k, v)
    if (parent) parent.append(n)
    return n
  }
  fmt(v, short = false) {
    const f = this.formatValue
    if (f === "pct") return `${Math.round(v * 10) / 10}%`
    if (f === "rs") {
      const r = v / 100
      if (short) {
        const c = (n, u) => `Rs ${(Math.floor(n * 10) / 10).toString()}${u}`   // floor: never overstate money
        if (Math.abs(r) >= 1e7) return c(r / 1e7, "cr")
        if (Math.abs(r) >= 1e5) return c(r / 1e5, "L")
        if (Math.abs(r) >= 1e3) return c(r / 1e3, "k")
        return `Rs ${Math.round(r)}`
      }
      return "Rs " + r.toLocaleString("en-PK", { minimumFractionDigits: 0, maximumFractionDigits: 2 })
    }
    return Number(v).toLocaleString("en-PK")
  }
  // Put the first candidate that fits maxW into the <text>, shrinking the font from `start`
  // down to 10 px; the last candidate is the fallback (CSSOM font-size: CSP-safe).
  fit(node, candidates, maxW, start) {
    let size = Math.max(10, start)
    node.style.fontSize = `${size}px`
    for (const c of candidates) {
      node.textContent = c
      if (node.getComputedTextLength() <= maxW) return size
    }
    while (size > 10 && node.getComputedTextLength() > maxW) { size -= 1; node.style.fontSize = `${size}px` }
    return size
  }
  size() {
    const r = this.element.getBoundingClientRect()
    return { w: Math.max(r.width, 120), h: Math.max(r.height, 40) }
  }
  svg(w, h, label) {
    this.element.querySelectorAll(":scope > svg, :scope > .ch-tip").forEach((n) => n.remove())
    const s = this.el("svg", { viewBox: `0 0 ${w} ${h}`, role: "img", "aria-label": label || this.element.getAttribute("aria-label") || "chart" })
    this.element.prepend(s)
    this.element.classList.add("drawn")
    return s
  }
  tip(x, y, title, sub) {
    let t = this.element.querySelector(":scope > .ch-tip")
    if (!t) { t = document.createElement("div"); t.className = "ch-tip"; t.setAttribute("aria-hidden", "true"); this.element.append(t) }
    t.textContent = title
    if (sub) { const s = document.createElement("small"); s.textContent = sub; t.append(s) }
    t.style.left = `${x}px`; t.style.top = `${y}px`     // CSSOM, allowed under style-src 'self'
    t.hidden = false
  }
  untip() { const t = this.element.querySelector(":scope > .ch-tip"); if (t) t.hidden = true }
  interactive(node, x, y, d) {
    node.setAttribute("tabindex", "0")
    node.setAttribute("role", "img")
    node.setAttribute("aria-label", `${d.l}: ${this.fmt(d.v)}${d.h ? ", " + d.h : ""}`)
    const show = () => { node.classList.add("hot"); this.tip(x, y, this.fmt(d.v), d.l + (d.h ? " · " + d.h : "")) }
    const hide = () => { node.classList.remove("hot"); this.untip() }
    node.addEventListener("mouseenter", show); node.addEventListener("focus", show)
    node.addEventListener("mouseleave", hide); node.addEventListener("blur", hide)
    node.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return
      const all = [...this.element.querySelectorAll("[tabindex='0']")]
      const i = all.indexOf(node) + (e.key === "ArrowRight" ? 1 : -1)
      all[i]?.focus(); e.preventDefault()
    })
  }

  draw() {
    const d = this.dataValue || []
    const fn = { bar: this.bar, area: this.area, spark: this.spark, donut: this.donut, gauge: this.gauge, heat: this.heat }[this.kindValue]
    if (fn && (d.length || this.kindValue === "gauge")) fn.call(this, d)
  }

  // ---------- bar ----------
  bar(d) {
    const { w, h } = this.size()
    const pad = { l: 44, r: 6, t: 10, b: 22 }
    const s = this.svg(w, h)
    const max = Math.max(...d.map((x) => x.v), 1)
    const ih = h - pad.t - pad.b, iw = w - pad.l - pad.r
    this.yGrid(s, max, pad, w, ih)
    const bw = iw / d.length, gap = Math.min(10, bw * .28)
    const every = Math.ceil(d.length / Math.max(1, Math.floor(iw / 44)))
    d.forEach((x, i) => {
      const bh = Math.max(2, (x.v / max) * ih)
      const bx = pad.l + i * bw + gap / 2, by = pad.t + ih - bh
      const r = this.el("rect", { x: bx, y: by, width: Math.max(2, bw - gap), height: bh, rx: Math.min(6, (bw - gap) / 3),
                                  class: "ch-bar" + (x.dim ? " dim" : "") }, s)
      this.interactive(r, bx + (bw - gap) / 2, by, x)
      if (i % every === 0 || i === d.length - 1) this.el("text", { x: bx + (bw - gap) / 2, y: h - 6, "text-anchor": "middle", class: "ch-axis" }, s).textContent = x.l
    })
  }

  yGrid(s, max, pad, w, ih) {
    [0, .5, 1].forEach((f) => {
      const y = pad.t + ih - f * ih
      this.el("line", { x1: pad.l, x2: w - pad.r, y1: y, y2: y, class: "ch-grid" }, s)
      this.el("text", { x: pad.l - 8, y: y + 4, "text-anchor": "end", class: "ch-axis" }, s).textContent = this.fmt(max * f, true)
    })
  }

  // ---------- area / line ----------
  area(d, spark = false) {
    const { w, h } = this.size()
    const pad = spark ? { l: 2, r: 2, t: 4, b: 2 } : { l: 44, r: 10, t: 12, b: 22 }
    const s = this.svg(w, h)
    const max = Math.max(...d.map((x) => x.v), 1)
    const ih = h - pad.t - pad.b, iw = w - pad.l - pad.r
    if (!spark) this.yGrid(s, max, pad, w, ih)
    const pts = d.map((x, i) => [pad.l + (d.length === 1 ? iw / 2 : (i / (d.length - 1)) * iw), pad.t + ih - (x.v / max) * ih])
    const defs = this.el("defs", {}, s)
    const id = this.gid ||= "chg" + Math.random().toString(36).slice(2, 8)   // own gradient per chart
    const g = this.el("linearGradient", { id, x1: 0, x2: 0, y1: 0, y2: 1 }, defs)
    this.el("stop", { offset: "0%", class: "ch-stop-a" }, g); this.el("stop", { offset: "100%", class: "ch-stop-b" }, g)
    const line = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join("")
    this.el("path", { d: `${line}L${pts.at(-1)[0]},${pad.t + ih}L${pts[0][0]},${pad.t + ih}Z`, class: "ch-area", fill: `url(#${id})` }, s)
    this.el("path", { d: line, class: "ch-line" }, s)
    if (spark) return
    const every = Math.ceil(d.length / Math.max(1, Math.floor(iw / 48)))
    d.forEach((x, i) => {
      const [px, py] = pts[i]
      const dot = this.el("circle", { cx: px, cy: py, r: i === d.length - 1 ? 4 : 3, class: "ch-dot" }, s)
      this.interactive(dot, px, py, x)
      if (i % every === 0 || i === d.length - 1) this.el("text", { x: px, y: h - 6, "text-anchor": "middle", class: "ch-axis" }, s).textContent = x.l
    })
  }
  spark(d) { this.area(d, true) }

  // ---------- donut ----------
  donut(d) {
    const { w, h } = this.size()
    const s = this.svg(w, h)
    const cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 4, r = R * .64
    const total = d.reduce((a, x) => a + x.v, 0) || 1
    let a0 = -Math.PI / 2
    d.forEach((x, i) => {
      const a1 = a0 + (x.v / total) * Math.PI * 2 - 0.0001
      const large = a1 - a0 > Math.PI ? 1 : 0
      const p = (a, rad) => `${(cx + rad * Math.cos(a)).toFixed(2)},${(cy + rad * Math.sin(a)).toFixed(2)}`
      const path = `M${p(a0, R)}A${R},${R} 0 ${large} 1 ${p(a1, R)}L${p(a1, r)}A${r},${r} 0 ${large} 0 ${p(a0, r)}Z`
      const node = this.el("path", { d: path, class: `ch-slice ch-s${(i % 6) + 1}` }, s)
      const mid = (a0 + a1) / 2
      this.interactive(node, cx + R * .82 * Math.cos(mid), cy + R * .82 * Math.sin(mid), { ...x, h: `${Math.round((x.v / total) * 100)}%` })
      a0 = a1 + 0.0001
    })
    const o = this.optionsValue || {}
    // W6: the centre label must fit inside the hole (2r) at every size: full amount, then
    // the compact form (Rs 36.0k), then a smaller font - never over the ring.
    const big = this.el("text", { x: cx, y: cy + 4, "text-anchor": "middle", class: "ch-big" }, s)
    const fs = this.fit(big, [o.center || this.fmt(total), o.short || this.fmt(total, true)], r * 2 * 0.78, Math.min(26, r * 0.42))
    big.setAttribute("y", o.sub ? cy : cy + fs * 0.35)
    if (o.sub) {
      const sub = this.el("text", { x: cx, y: cy + Math.max(13, fs * 0.8), "text-anchor": "middle", class: "ch-sub" }, s)
      this.fit(sub, [o.sub], r * 2 * 0.7, Math.min(11.5, Math.max(9, fs * 0.5)))
    }
  }

  // ---------- gauge (0..100) ----------
  gauge() {
    const o = this.optionsValue || {}
    const v = Math.max(0, Math.min(100, Number(o.value ?? 0)))
    const { w, h } = this.size()
    const s = this.svg(w, h, `${o.label || "Gauge"}: ${o.center || v + "%"}`)
    const sw = Math.max(10, w * .075), cx = w / 2, R = Math.min(w / 2, h * .86) - sw / 2, cy = R + sw / 2 + 2
    const arc = `M${cx - R},${cy}A${R},${R} 0 0 1 ${cx + R},${cy}`
    this.el("path", { d: arc, class: "ch-track", "stroke-width": sw, "stroke-linecap": "round" }, s)
    const len = Math.PI * R
    const fg = this.el("path", { d: arc, class: `ch-arc ${o.tone || "brand"}`, "stroke-width": sw, "stroke-dasharray": len, "stroke-dashoffset": len }, s)
    requestAnimationFrame(() => fg.setAttribute("stroke-dashoffset", len * (1 - v / 100)))
    const big = this.el("text", { x: cx, y: cy - 6, "text-anchor": "middle", class: "ch-big" }, s)
    this.fit(big, [o.center || `${v}%`, o.short].filter(Boolean), (R - sw / 2) * 2 * 0.8, Math.min(26, R * 0.38))
    if (o.sub) this.fit(this.el("text", { x: cx, y: cy + 14, "text-anchor": "middle", class: "ch-sub" }, s), [o.sub], (R - sw / 2) * 2 * 0.85, 11.5)
  }

  // ---------- heat-map: rows [{l, cells:[n..]}], options.cols = labels ----------
  heat(d) {
    const o = this.optionsValue || {}
    const cols = o.cols || []
    const { w, h } = this.size()
    const s = this.svg(w, h)
    const pad = { l: 44, t: 4, b: 18 }
    const cw = (w - pad.l) / Math.max(cols.length, 1), chh = (h - pad.t - pad.b) / d.length
    const max = Math.max(1, ...d.flatMap((r) => r.cells))
    d.forEach((row, ri) => {
      this.el("text", { x: pad.l - 8, y: pad.t + ri * chh + chh / 2 + 4, "text-anchor": "end", class: "ch-axis" }, s).textContent = row.l
      row.cells.forEach((n, ci) => {
        const lvl = n === 0 ? 0 : Math.min(4, Math.ceil((n / max) * 4))
        const x = pad.l + ci * cw + 2, y = pad.t + ri * chh + 2
        const rect = this.el("rect", { x, y, width: Math.max(2, cw - 4), height: Math.max(2, chh - 4), rx: 4, class: `ch-cell ch-h${lvl}` }, s)
        this.interactive(rect, x + cw / 2, y, { l: `${row.l} ${cols[ci] || ""}`, v: n, h: n === 1 ? "alert" : "alerts" })
      })
    })
    cols.forEach((c, ci) => { if (ci % 2 === 0) this.el("text", { x: pad.l + ci * cw + cw / 2, y: h - 4, "text-anchor": "middle", class: "ch-axis" }, s).textContent = c })
  }
}
