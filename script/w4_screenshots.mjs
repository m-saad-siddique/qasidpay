// W4 screenshots against the running app (https://localhost:8443), demo users from db/seeds.rb.
import { chromium } from "playwright-core"
import fs from "node:fs"
import { execSync } from "node:child_process"
const APP = "/Users/macbookpro/Documents/AI/AI Training/qasidpay"
const totp = (email) => execSync(`docker compose exec -T web bin/rails runner 'puts User.find_by!(email_address: "${email}").totp.now' 2>/dev/null`, { cwd: APP }).toString().trim().split("\n").pop()
const BASE = "https://localhost:8443"
const OUT = process.argv[2]
const exe = fs.readdirSync(`${process.env.HOME}/Library/Caches/ms-playwright`).filter((d) => d.startsWith("chromium_headless_shell")).sort().pop()
const browser = await chromium.launch({ executablePath: `${process.env.HOME}/Library/Caches/ms-playwright/${exe}/chrome-headless-shell-mac-arm64/chrome-headless-shell` })
const log = []
const errors = []
async function session(email, password) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1360, height: 900 } })
  const page = await ctx.newPage()
  page.on("console", (m) => { if (m.type() === "error") errors.push(`${email}: ${m.text()}`) })
  await page.goto(`${BASE}/session/new`)
  await page.fill("input[name=email_address]", email)
  await page.fill("input[name=password]", password)
  await Promise.all([page.waitForLoadState("networkidle"), page.click("button[type=submit], input[type=submit]")])
  if (page.url().includes("/two_factor")) {
    await page.fill("input[name=code]", totp(email))
    await Promise.all([page.waitForNavigation(), page.click("button[type=submit], input[type=submit]")])
  }
  return page
}
async function shot(page, name, path) {
  for (let i = 0; i < 5; i++) {   // web may be restarting (other workstreams): retry 502s
    const r = await page.goto(`${BASE}${path}`, { waitUntil: "networkidle" })
    if (r && r.status() !== 502) break
    await page.waitForTimeout(3000)
  }
  await page.screenshot({ path: `${OUT}/W4-${name}.png`, fullPage: !name.includes("ops-risk") })
  log.push(`${name}: ${path} -> ${new URL(page.url()).pathname} "${await page.title()}"`)
}
const pw = process.argv[3]
let p = await session("ayesha@qasidpay.test", pw)
await Promise.all([p.waitForNavigation(), p.click("button[name=mode][value=test]")])
for (const [n, path] of [["01-currencies", "/currencies"], ["02-pots", "/pots"], ["03-insights", "/insights"], ["04-cards", "/card"],
  ["05-bills", "/bills"], ["06-raast", "/beneficiaries"], ["07-subscriptions", "/my_subscriptions"], ["08-notifications", "/notifications"], ["09-kyc", "/kyc"]]) await shot(p, n, path)
p = await session("hamza@qasidpay.test", pw)
await Promise.all([p.waitForNavigation(), p.click("button[name=mode][value=test]")])
for (const [n, path] of [["10-biz-links", "/biz/payment_links"], ["11-biz-disputes", "/biz/disputes"], ["12-biz-marketplace", "/biz/connected_accounts"],
  ["13-biz-plans", "/biz/plans"], ["14-biz-test-clocks", "/biz/test_clocks"], ["15-biz-invoices", "/biz/invoices"], ["16-biz-payouts", "/biz/payouts"], ["17-docs", "/docs"]]) await shot(p, n, path)
p = await session("ops@qasidpay.test", pw)
for (const [n, path] of [["18-ops-risk", "/ops/risk_cases"], ["19-ops-kyc", "/ops/kyc_applications"], ["20-ops-disputes", "/ops/disputes"]]) await shot(p, n, path)
log.push(`console errors: ${errors.length ? errors.join(" | ") : "none"}`)
fs.writeFileSync(`${OUT}/W4-browser.txt`, log.join("\n") + "\n")
console.log(log.join("\n"))
await browser.close()
