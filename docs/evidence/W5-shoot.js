// W5 UI audit / evidence shooter.
//   node w5_shoot.js <outDir> <prefix> [widths=1440,1024,390] [only=regex] [theme=light|dark]
// Logs in as each persona, visits every route, saves full-page PNGs and a JSON report with
// automated checks: console/CSP errors, horizontal overflow, small touch targets, unlabeled
// inputs, sidebar overflow, LCP and CLS.
const puppeteer = require("puppeteer-core");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const BASE = "https://localhost:8443";
const APP = "/Users/macbookpro/Documents/AI/AI Training/qasidpay";
const OUT = process.argv[2];
const PREFIX = process.argv[3] || "W5";
const WIDTHS = (process.argv[4] || "1440,1024,390").split(",").map(Number);
const ONLY = process.argv[5] && process.argv[5] !== "-" ? new RegExp(process.argv[5]) : null;
const THEME = process.argv[6] || "light";
const PASSWORD = "sandbox-pass-2026";
const IDS = JSON.parse(fs.readFileSync(process.env.W5_IDS || path.join(__dirname, "../w5/ids.json"), "utf8"));
fs.mkdirSync(OUT, { recursive: true });

function rails(code) {
  return execFileSync("docker", ["compose", "exec", "-T", "web", "bin/rails", "runner", code], { cwd: APP, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
}
function totp(secret, t = Date.now()) {
  const alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of secret.replace(/=+$/, "")) bits += alph.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = crypto.createHmac("sha1", key).update(ctr).digest();
  const o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1e6)).padStart(6, "0");
}

const I = IDS;
const PERSONAS = [
  { who: "public", email: null, routes: [
    ["home", "/"], ["signin", "/session/new"], ["register", "/registration/new"],
    ["chain", "/chain"], ["chain-block", `/chain/blocks/${I.chain_block}`], ["chain-tx", `/chain/tx/${I.chain_tx}`],
    ["link-page", `/l/${I.link}`], ["invoice-page", `/i/${I.invoice}`], ["subscribe-page", `/s/${I.plan}`],
    ["checkout-open-public", `/pay/${I.checkout_open[0]}?secret=${I.checkout_open[1]}`],
  ] },
  { who: "ayesha", email: "ayesha@qasidpay.test", totp: true, routes: [
    ["wallet", "/wallet"], ["pay-hub", "/move"], ["more", "/more"], ["activity", "/activity"],
    ["scan", "/scan"], ["send", "/transfers/new"], ["receipt", `/transfers/${I.transfer}`],
    ["quick-pay", `/to/${I.handle}`], ["receive", "/receive"], ["request-new", "/r/new"], ["request", `/r/${I.request}`],
    ["card", "/card"], ["credit", "/credit"], ["currencies", "/currencies"], ["beneficiaries", "/beneficiaries"],
    ["scheduled", "/scheduled_transfers"], ["bills", "/bills"], ["split-new", "/split_bills/new"], ["split", `/split_bills/${I.split}`],
    ["pots", "/pots"], ["insights", "/insights"], ["notifications", "/notifications"], ["kyc", "/kyc"],
    ["subscriptions", "/my_subscriptions"], ["security", "/security"], ["topup", "/topups/new"], ["withdraw", "/withdrawals/new"],
    ["merchant-qr", `/m/${I.merchant_qr}`], ["onboarding", "/biz/onboarding/new"], ["docs", "/docs"],
    ["checkout-open", `/pay/${I.checkout_open[0]}?secret=${I.checkout_open[1]}`], ["styleguide", "/styleguide"],
  ] },
  { who: "bilal", email: "bilal@qasidpay.test", routes: [["wallet", "/wallet"], ["kyc", "/kyc"]] },
  { who: "hamza", email: "hamza@qasidpay.test", routes: [
    ["biz-dashboard", "/biz/dashboard"], ["biz-pos", "/biz/pos"], ["biz-pos-charge", "/biz/pos?amount=350"], ["biz-api-keys", "/biz/api_keys"],
    ["biz-webhooks", "/biz/webhooks"], ["biz-links", "/biz/payment_links"], ["biz-invoices", "/biz/invoices"],
    ["biz-plans", "/biz/plans"], ["biz-subscriptions", "/biz/subscriptions"], ["biz-test-clocks", "/biz/test_clocks"],
    ["biz-disputes", "/biz/disputes"], ["biz-dispute", `/biz/disputes/${I.dispute}`], ["biz-connect", "/biz/connected_accounts"],
    ["biz-payouts", "/biz/payouts"], ["biz-wallet", "/wallet"],
  ] },
  { who: "ops", email: "ops@qasidpay.test", routes: [
    ["ops-console", "/ops/console"], ["ops-ledger", "/ops/ledger"], ["ops-audit", "/ops/audit"], ["ops-approvals", "/ops/approvals"],
    ["ops-risk", "/ops/risk_cases"], ["ops-risk-case", `/ops/risk_cases/${I.risk}`], ["ops-kyc", "/ops/kyc_applications"],
    ["ops-kyc-app", `/ops/kyc_applications/${I.kyc}`], ["ops-disputes", "/ops/disputes"], ["ops-chain", "/ops/chain"],
  ] },
  { who: "ops2", email: "ops2@qasidpay.test", routes: [["ops-approvals", "/ops/approvals"]] },
];

const INJECT = `(() => {
  window.__m = { cls: 0, lcp: 0, csp: [] };
  try { new PerformanceObserver(l => { for (const e of l.getEntries()) if (!e.hadRecentInput) window.__m.cls += e.value }).observe({ type: "layout-shift", buffered: true }) } catch (e) {}
  try { new PerformanceObserver(l => { const es = l.getEntries(); window.__m.lcp = es[es.length - 1].startTime }).observe({ type: "largest-contentful-paint", buffered: true }) } catch (e) {}
  document.addEventListener("securitypolicyviolation", e => window.__m.csp.push(e.violatedDirective + " " + e.blockedURI));
})()`;

async function checks(page, width) {
  return page.evaluate((width) => {
    const r = {};
    const de = document.documentElement;
    r.hscroll = de.scrollWidth > window.innerWidth + 1 ? de.scrollWidth : 0;
    r.wide = [...document.querySelectorAll("body *")].filter((e) => {
      const b = e.getBoundingClientRect(); const cs = getComputedStyle(e);
      return b.right > window.innerWidth + 2 && b.width > 0 && cs.position !== "fixed" && !e.closest("[data-scroll-x], .cb-strip, .people, .carousel, .table-wrap, pre, .chain, .scroll-x");
    }).slice(0, 6).map((e) => e.tagName.toLowerCase() + (e.className && typeof e.className === "string" ? "." + e.className.split(" ").join(".") : ""));
    const side = document.querySelector(".side");
    r.sideOverflow = side ? Math.max(0, side.scrollHeight - side.clientHeight) : 0;
    r.smallTargets = width <= 400 ? [...document.querySelectorAll("a, button, input:not([type=hidden]), select, summary, [role=button]")].filter((e) => {
      const b = e.getBoundingClientRect(); if (!b.width || !b.height) return false;
      if (e.closest("p, td .small, .hint, .small")) return false;
      if (e.matches("input[type=checkbox], input[type=radio]") && (e.closest(".seg") || (e.closest("label") && e.closest("label").getBoundingClientRect().height >= 24))) return false; // the label is the target // inline text links are exempt (WCAG 2.5.8 inline exception)
      return b.width < 24 || b.height < 24;
    }).length : null;
    r.unlabeled = [...document.querySelectorAll("input:not([type=hidden]):not([type=submit]):not([type=button]), select, textarea")].filter((e) => {
      if (e.getAttribute("aria-label") || e.getAttribute("aria-labelledby")) return false;
      if (e.id && document.querySelector(`label[for="${CSS.escape(e.id)}"]`)) return false;
      if (e.closest("label")) return false;
      return true;
    }).map((e) => e.name || e.id || e.type).slice(0, 8);
    r.checkColumn = [...document.querySelectorAll("label.check")].filter((l) => getComputedStyle(l).flexDirection === "column").length;
    r.emoji = (document.body.innerText.match(/\p{Extended_Pictographic}/gu) || []).length;
    // W6: chart centre labels must fit inside the donut hole / gauge arc (no text over the ring)
    r.chartLabelOverflow = [...document.querySelectorAll(".chart-box[data-chart-kind-value=donut], .chart-box[data-chart-kind-value=gauge]")].flatMap((box) => {
      const t = box.querySelector("svg text.ch-big"); if (!t) return [];
      const b = box.getBoundingClientRect(); const w = Math.max(b.width, 120), h = Math.max(b.height, 40);
      let room;
      if (box.dataset.chartKindValue === "donut") room = (Math.min(w, h) / 2 - 4) * 0.64 * 2;
      else { const sw = Math.max(10, w * .075); room = (Math.min(w / 2, h * .86) - sw / 2 - sw / 2) * 2; }
      const tw = t.getComputedTextLength();
      return tw > room + 1 ? [`${box.dataset.chartKindValue} "${t.textContent}" ${Math.round(tw)}px > ${Math.round(room)}px`] : [];
    });
    r.title = document.title;
    r.h1 = (document.querySelector("h1") || {}).textContent?.trim().slice(0, 60) || null;
    r.height = de.scrollHeight;
    return r;
  }, width);
}

async function login(page, p) {
  await page.goto(BASE + "/session/new", { waitUntil: "load" });
  await page.waitForSelector("#email_address");
  await page.type("#email_address", p.email); await page.type("#password", PASSWORD);
  await Promise.all([page.waitForNavigation({ waitUntil: "load" }), page.click("form[action='/session'] [type=submit]")]);
  if (new URL(page.url()).pathname.startsWith("/two_factor")) {
    const secret = rails(`puts User.find_by!(email_address: "${p.email}").totp_secret`);
    let last = Number(rails(`puts User.find_by!(email_address: "${p.email}").last_totp_step.to_i`));
    if (last > 1e9) last = Math.floor(last / 30);   // stored as the step's unix time
    while (Math.floor(Date.now() / 30000) <= last) await new Promise((r) => setTimeout(r, 2000));
    await page.type("input[name=code]", totp(secret));
    await Promise.all([page.waitForNavigation({ waitUntil: "load" }), page.click("form [type=submit]")]);
  }
  return new URL(page.url()).pathname;
}

async function launchRetry(opts) {
  for (let i = 1; ; i++) {
    try { return await puppeteer.launch({ ...opts, timeout: 180000 }) } catch (e) { if (i >= 3) throw e; console.log("chrome launch retry", i, e.message.slice(0, 80)) }
  }
}

(async () => {
  const report = [];
  for (const p of PERSONAS) {
    const routes = p.routes.filter(([n]) => !ONLY || ONLY.test(`${p.who}-${n}`));
    if (!routes.length) continue;
    const browser = await launchRetry({
      executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      headless: "new", timeout: 90000, protocolTimeout: 120000, userDataDir: `/private/tmp/claude-501/s/401646865898/scratchpad/w5-chrome-${p.who}`,
      args: ["--ignore-certificate-errors", "--no-first-run", "--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream"],
    });
    const page = await browser.newPage();
    if (THEME === "dark") await page.emulateMediaFeatures([{ name: "prefers-color-scheme", value: "dark" }]);
    const errors = [];
    page.on("console", (m) => { if (m.type() === "error") errors.push(m.text().slice(0, 200)); });
    page.on("pageerror", (e) => errors.push("pageerror: " + e.message.slice(0, 200)));
    page.on("response", (res) => { if (res.status() >= 500) errors.push(`HTTP ${res.status()} ${res.url().slice(0, 120)}`); });
    await page.evaluateOnNewDocument(INJECT);
    await page.setViewport({ width: 1440, height: 900 });
    if (p.email) {
      // reuse the session cookie between runs when it is still valid
      await page.goto(BASE + "/wallet", { waitUntil: "load" });
      if (new URL(page.url()).pathname.startsWith("/session")) console.log(p.who, "login ->", await login(page, p));
      else if (new URL(page.url()).pathname.startsWith("/two_factor")) { await page.goto(BASE + "/session/new"); console.log(p.who, "login ->", await login(page, p)); }
    }
    for (const [name, url] of routes) {
      for (const w of WIDTHS) {
        errors.length = 0;
        const mobile = w <= 400;
        await page.setViewport({ width: w, height: mobile ? 844 : 900, isMobile: mobile, hasTouch: mobile, deviceScaleFactor: 1 });
        let status = 0;
        for (let attempt = 1; attempt <= 5; attempt++) {   // web may be restarted by other work: wait and retry
          errors.length = 0; status = 0;
          try {
            const res = await page.goto(BASE + url, { waitUntil: "load", timeout: 60000 });
            status = res ? res.status() : 0;
          } catch (e) { errors.push("nav: " + e.message.slice(0, 120)); }
          if (status > 0 && status < 500) break;
          console.log(`retry ${url} (status ${status})`); await new Promise((r) => setTimeout(r, 15000));
          if (p.email && new URL(page.url()).pathname.startsWith("/session")) await login(page, p).catch(() => {});
        }
        await new Promise((r) => setTimeout(r, 900));
        const c = await checks(page, w).catch((e) => ({ err: e.message }));
        const m = await page.evaluate(() => window.__m).catch(() => ({}));
        const file = `${PREFIX}-${p.who}-${name}-${w}${THEME === "dark" ? "-dark" : ""}.png`;
        let height = Math.min(c.height || 900, 5000);
        if (mobile) {   // grow the viewport to the page so the fixed tab bar sits at the bottom and lazy frames load
          await page.setViewport({ width: w, height, isMobile: true, hasTouch: true, deviceScaleFactor: 1 });
          await new Promise((r) => setTimeout(r, 900));
          height = Math.min(await page.evaluate(() => document.documentElement.scrollHeight), 5000);
          await page.setViewport({ width: w, height, isMobile: true, hasTouch: true, deviceScaleFactor: 1 });
        }
        await page.screenshot({ path: path.join(OUT, file), clip: { x: 0, y: 0, width: w, height }, captureBeyondViewport: true }).catch((e) => errors.push("shot: " + e.message));
        const row = { persona: p.who, name, url: url.replace(/secret=[^&]+/, "secret=…"), width: w, status, final: new URL(page.url()).pathname, file,
          lcp: Math.round(m.lcp || 0), cls: Number((m.cls || 0).toFixed(4)), csp: m.csp || [], errors: [...errors], ...c };
        report.push(row);
        console.log(`${p.who}/${name}@${w} ${status} ${row.final} lcp=${row.lcp} cls=${row.cls} hs=${row.hscroll} side=${row.sideOverflow} err=${row.errors.length + row.csp.length}`);
      }
    }
    await browser.close();
  }
  fs.writeFileSync(path.join(OUT, `${PREFIX}-report${ONLY ? "-" + (process.argv[7] || "partial") : ""}${THEME === "dark" ? "-dark" : ""}.json`), JSON.stringify(report, null, 1));
})();
