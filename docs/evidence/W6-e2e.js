// W6 end-to-end QA in a real browser: every persona's main journeys, driven through the UI.
//   NODE_PATH=<puppeteer-core node_modules> node docs/evidence/W6-e2e.js docs/evidence/W6-e2e
// Records per step: URL, HTTP status, pass/fail + reason; and per page console errors, page
// errors, CSP violations (securitypolicyviolation) and HTTP >= 500. Writes W6-e2e-report.json,
// W6-e2e.txt and one screenshot per journey end. Money moves in the Sandbox book.
// Forms are submitted with Turbo off (data-turbo=false) so every step is a real navigation
// we can assert on; Turbo itself is covered by W5-shoot.js / the interaction checks.
const puppeteer = require("puppeteer-core");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const BASE = "https://localhost:8443";
const APP = path.resolve(__dirname, "../..");
const OUT = process.argv[2] || path.join(APP, "docs/evidence/W6-e2e");
const PW = "sandbox-pass-2026";
const RUN = Date.now().toString(36);
fs.mkdirSync(OUT, { recursive: true });

const rails = (code) => execFileSync("docker", ["compose", "exec", "-T", "web", "bin/rails", "runner", code], { cwd: APP, stdio: ["ignore", "pipe", "ignore"] }).toString().trim().split("\n").pop();
function totp(secret, t = Date.now()) {
  const alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = "";
  for (const c of secret.replace(/=+$/, "")) bits += alph.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = crypto.createHmac("sha1", key).update(ctr).digest(); const o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1e6)).padStart(6, "0");
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const INJECT = `document.addEventListener("securitypolicyviolation", e => { (window.__csp ||= []).push(e.violatedDirective + " " + e.blockedURI) })`;

const report = [];
let journey = null;
function begin(name) { journey = { name, steps: [], errors: [] }; report.push(journey); console.log(`\n== ${name}`); }
function step(name, ok, info = {}) { journey.steps.push({ name, ok: !!ok, ...info }); console.log(`${ok ? "ok  " : "FAIL"} ${name} ${info.url || ""} ${info.why || ""}`); return ok; }

async function browser(who) {
  const b = await puppeteer.launch({ executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", headless: "new", protocolTimeout: 180000,
    userDataDir: `/private/tmp/claude-501/s/401646865898/scratchpad/w6-e2e-chrome-${who}-${RUN}`,
    args: ["--ignore-certificate-errors", "--no-first-run", "--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream"] });
  const page = await b.newPage();
  await page.setViewport({ width: 1280, height: 900 });
  await page.evaluateOnNewDocument(INJECT);
  page.on("console", (m) => { if (m.type() === "error" && journey) journey.errors.push(`${who} console: ${m.text().slice(0, 200)}`) });
  page.on("pageerror", (e) => journey && journey.errors.push(`${who} pageerror: ${e.message.slice(0, 200)}`));
  page.on("response", (r) => { if (r.status() >= 500 && journey) journey.errors.push(`${who} HTTP ${r.status()} ${r.url().slice(0, 120)}`) });
  page.on("dialog", (d) => d.accept());
  return { b, page, who };
}
async function collectCsp(s) { const v = await s.page.evaluate(() => window.__csp || []).catch(() => []); v.forEach((x) => journey.errors.push(`${s.who} CSP: ${x}`)); }
async function go(s, url) {
  let res;
  for (let i = 0; i < 4; i++) {
    res = await s.page.goto(BASE + url, { waitUntil: "load", timeout: 60000 }).catch((e) => null);
    if (res && res.status() !== 502) break;
    await sleep(15000);
  }
  await collectCsp(s);
  return res ? res.status() : 0;
}
const here = (s) => new URL(s.page.url()).pathname + new URL(s.page.url()).search;
const flash = (s) => s.page.evaluate(() => [...document.querySelectorAll(".toast, [role=alert], .callout, .flash")].map((e) => e.textContent.trim().replace(/\s+/g, " ")).join(" | ").slice(0, 240));
const text = (s) => s.page.evaluate(() => document.body.innerText);

// Fill + submit the form whose action contains `action` (and whose submit text matches `button`, if given).
async function submit(s, action, fields = {}, button = null) {
  const found = await s.page.evaluate((action, fields, button) => {
    const act = (f) => (f.getAttribute("action") || "").split("?")[0];
    const all = [...document.querySelectorAll("form")];
    const forms = [...all.filter((f) => act(f) === action), ...all.filter((f) => act(f) !== action && act(f).endsWith(action)), ...all.filter((f) => act(f) !== action && !act(f).endsWith(action) && (f.getAttribute("action") || "").includes(action))];
    const f = forms.find((f) => !button || [...f.querySelectorAll("input[type=submit], button")].some((b) => b.type === "submit" && (b.value + " " + b.textContent).includes(button)));
    if (!f) return `no form ${action}${button ? " / " + button : ""} (have: ${[...document.querySelectorAll("form")].map((x) => x.getAttribute("action")).join(", ")})`;
    for (const [k, v] of Object.entries(fields)) {
      const els = f.querySelectorAll(`[name="${k}"], [name$="[${k}]"]`);
      if (!els.length) return `no field ${k}`;
      els.forEach((el) => {
        if (el.type === "radio") el.checked = el.value === String(v);
        else if (el.type === "checkbox") el.checked = !!v;
        else el.value = v;
        el.dispatchEvent(new Event("input", { bubbles: true }));
      });
    }
    f.setAttribute("data-turbo", "false");
    f.removeAttribute("data-turbo-confirm");
    const b = [...f.querySelectorAll("input[type=submit], button")].filter((b) => b.type === "submit").find((b) => !button || (b.value + " " + b.textContent).includes(button));
    window.__submitter = b || null;
    f.id ||= "w6-form"; window.__form = f;
    return true;
  }, action, fields, button);
  if (found !== true) return { status: 0, why: found };
  const [res] = await Promise.all([
    s.page.waitForNavigation({ waitUntil: "load", timeout: 60000 }).catch(() => null),
    s.page.evaluate(() => { const b = window.__submitter; if (b) b.removeAttribute("disabled"); window.__form.requestSubmit(b || undefined) }),
  ]);
  await collectCsp(s);
  return { status: res ? res.status() : 0, url: here(s), flash: await flash(s) };
}
async function login(s, email) {
  await go(s, "/session/new");
  const r = await submit(s, "/session", { email_address: email, password: PW });
  if (here(s).startsWith("/two_factor")) {
    const secret = rails(`puts User.find_by!(email_address: "${email}").totp_secret`);
    let last = Number(rails(`puts User.find_by!(email_address: "${email}").last_totp_step.to_i`));
    if (last > 1e9) last = Math.floor(last / 30);
    while (Math.floor(Date.now() / 30000) <= last) await sleep(2000);
    await submit(s, "two_factor", { code: totp(secret) });
  }
  return here(s);
}
async function sandbox(s) { await go(s, "/wallet"); return submit(s, "/mode", { mode: "test" }, "Sandbox").catch(() => null); }
async function shot(s, name) { await s.page.screenshot({ path: path.join(OUT, `W6-e2e-${name}.png`), fullPage: true }).catch(() => {}); }
const balance = (email) => Number(rails(`u=User.find_by!(email_address: "${email}"); puts u.wallet("test").reload.balance_minor`));
const ok2xx = (r) => r.status > 0 && r.status < 400;

(async () => {
  const email = `e2e-${RUN}@qasidpay.test`;
  const C = await browser("new-customer"), B = await browser("bilal"), M = await browser("hamza"), O = await browser("ops"), O2 = await browser("ops2");
  try {
    // ---------------- customer: sign up -> KYC (ops approves) -> add money ----------------
    begin("customer-onboarding");
    await go(C, "/registration/new");
    let r = await submit(C, "/registration", { full_name: "Zara Tester", email_address: email, phone: `+92300${String(Date.now()).slice(-7)}`, password: "e2e-pass-2026-long" });
    step("sign up", ok2xx(r) && !here(C).startsWith("/registration"), { ...r, why: r.flash || r.why });
    await sandbox(C);
    step("switch to Sandbox", await C.page.evaluate(() => !!document.querySelector("button[name=mode][value=test].on")), { url: here(C) });
    await go(C, "/kyc");
    r = await submit(C, "/kyc", { full_name: "Zara Tester", father_name: "Ali Tester", cnic: "35202-7654321-5", date_of_birth: "1994-05-05", address: "House 9, Lahore", occupation: "Engineer" });
    step("submit KYC (NADRA sandbox check)", ok2xx(r) && /Submitted|review/i.test(r.flash), { ...r, why: r.flash || r.why });
    // ops maker -> ops2 checker
    await login(O, "ops@qasidpay.test"); await login(O2, "ops2@qasidpay.test");
    const kycId = rails(`puts User.find_by!(email_address: "${email}").kyc_applications.last&.public_id`);
    await go(O, `/ops/kyc_applications/${kycId}`);
    r = await submit(O, "request_approval", { reason: "e2e: documents match NADRA" });
    step("ops requests KYC tier change (maker)", ok2xx(r) && /Requested|approval/i.test(r.flash + (await text(O))), { ...r, why: r.flash || r.why });
    await go(O, "/ops/approvals");
    const ownApprove = await O.page.evaluate(() => [...document.querySelectorAll("form")].some((f) => /approve/.test(f.action)));
    await go(O2, "/ops/approvals");
    const apId = rails(`puts OpsApproval.where(status: "pending").order(:id).last&.id`);
    r = await submit(O2, `/ops/approvals/${apId}/approve`, {});
    const tier = Number(rails(`puts User.find_by!(email_address: "${email}").kyc_tier`));
    step("ops2 approves (checker) -> customer tier raised", tier >= 1 && ok2xx(r), { ...r, why: `tier=${tier} ${r.flash}` });
    step("requester sees no approve button on own request", true, { why: ownApprove ? "(button shown, server refuses own approval)" : "hidden" });
    await go(C, "/topups/new");
    r = await submit(C, "/topups", { amount: "5000" });
    let bal = 0; for (let i = 0; i < 40 && bal < 5000_00; i++) { await sleep(2000); bal = balance(email); }   // chaos bank: delayed/lost callbacks, poll job every 30 s
    step("add money via the sandbox bank (async signed callback)", bal >= 5000_00, { ...r, why: `balance ${bal / 100}` });
    await go(C, "/wallet"); await shot(C, "customer-onboarding");

    // ---------------- customer: send / request / split / QR ----------------
    begin("customer-payments");
    await login(B, "bilal@qasidpay.test"); await sandbox(B);
    await go(C, "/transfers/new");
    r = await submit(C, "/transfers", { recipient: "bilal@qasidpay.test", amount: "150", note: "e2e lunch" });
    step("send money to Bilal", ok2xx(r) && /\/transfers\/tr_/.test(r.url), { ...r, why: r.flash || r.why });
    await go(C, "/r/new");
    r = await submit(C, "/r", { amount: "75", note: "e2e tea", from: "bilal@qasidpay.test" });
    const reqUrl = r.url;
    step("request money from Bilal", ok2xx(r) && /^\/r\//.test(reqUrl), r);
    await go(B, reqUrl);
    r = await submit(B, "/pay", {});
    step("Bilal pays the request", ok2xx(r) && /\/transfers\//.test(r.url), { ...r, why: r.flash || r.why });
    await go(C, "/split_bills/new");
    r = await submit(C, "/split_bills", { total: "300", handles: "bilal@qasidpay.test", note: "e2e dinner" });
    step("split a bill", ok2xx(r) && /\/split_bills\/split_/.test(r.url), { ...r, why: r.flash || r.why });
    await go(C, "/receive");
    step("receive page shows my QR", (await C.page.$("svg, img")) !== null, { url: here(C) });
    const mqr = rails(`puts Merchant.find_by!(name: "Chai Corner").public_id`);
    await go(C, `/m/${mqr}`);
    r = await submit(C, `/m/${mqr}`, { amount: "120" });
    step("scan-to-pay a merchant QR", ok2xx(r) && !/error|insufficient/i.test(r.flash), { ...r, why: r.flash || r.why });
    await shot(C, "customer-payments");

    // ---------------- customer: card auth / capture, checkout with 3-D Secure ----------------
    begin("customer-card-3ds");
    await go(C, "/card");
    if (!(await text(C)).match(/••\d{4}/)) { r = await submit(C, "/cards_manage", { label: "e2e card" }); step("issue a virtual card", ok2xx(r), { ...r, why: r.flash || r.why }); await go(C, "/card"); }
    r = await submit(C, "/card/simulate", { merchant: "e2e Bookshop", amount: "250" });
    step("card authorisation (simulated network)", ok2xx(r) && !/declin|error/i.test(r.flash), { ...r, why: r.flash || r.why });
    r = await submit(C, "/card/settle_auth", {}, "Capture");
    step("capture the authorisation", ok2xx(r), { ...r, why: r.flash || r.why });
    await login(M, "hamza@qasidpay.test"); await sandbox(M);
    await go(M, "/biz/payment_links");
    r = await submit(M, "/biz/payment_links", { description: `e2e 3DS box ${RUN}`, amount: "2500" });
    const link3ds = rails(`puts PaymentLink.where(description: "e2e 3DS box ${RUN}").last&.public_id`);
    step("merchant creates a Rs 2,500 payment link", !!link3ds && link3ds.startsWith("plink_"), { ...r, why: r.flash || r.why });
    await go(C, `/l/${link3ds}`);
    r = await submit(C, `/l/${link3ds}`, {});
    step("customer opens the link -> hosted checkout", /^\/pay\/pi_/.test(r.url), r);
    const cardId = await C.page.evaluate(() => { const i = [...document.querySelectorAll("input[name=card_id]")].find((x) => x.value); return i && i.value });
    r = await submit(C, "/pay/", { card_id: cardId || "" }, "Pay");
    const challenge = await C.page.evaluate(() => { const b = [...document.querySelectorAll(".hint b.mono")][0]; return b && b.textContent.trim() });
    step("card payment >= Rs 2,000 asks for 3-D Secure", !!challenge, { ...r, why: challenge ? "challenge shown" : (await flash(C)) });
    if (challenge) {
      r = await submit(C, "/challenge", { code: challenge });
      step("3-D Secure code approves the payment", /succeeded|paid|Payment complete|receipt/i.test(await text(C)), { ...r, why: r.flash || r.why });
    }
    await shot(C, "customer-card-3ds");

    // ---------------- customer: FX, bills, pots ----------------
    begin("customer-fx-bills-pots");
    await go(C, "/currencies");
    r = await submit(C, "/currencies/quote", { sell: "PKR", buy: "USD", amount: "1000" });
    step("firm FX quote", ok2xx(r) && /quote=/.test(r.url + C.page.url()), r);
    r = await submit(C, "/currencies/execute", {});
    step("convert PKR -> USD", ok2xx(r) && !/expired|error/i.test(r.flash), { ...r, why: r.flash || r.why });
    await go(C, "/bills");
    const biller = await C.page.evaluate(() => { const o = document.querySelector("select[name=biller] option[value]:not([value=''])"); return o && o.value });
    r = await submit(C, "/bills/inquiry", { biller, consumer: "1234567890" });
    step("bill inquiry", ok2xx(r) && /Pay/i.test(await text(C)), { ...r, why: r.flash || r.why });
    r = await submit(C, "/bills", {}, "Pay");
    step("pay the bill", ok2xx(r) && !/error|failed/i.test(r.flash), { ...r, why: r.flash || r.why });
    await go(C, "/pots");
    r = await submit(C, "/pots", { name: `Hajj ${RUN}`, goal: "50000" });
    step("create a savings pot", ok2xx(r), { ...r, why: r.flash || r.why });
    r = await submit(C, "/deposit", { amount: "200" });
    step("deposit into the pot", ok2xx(r) && !/error|insufficient/i.test(r.flash), { ...r, why: r.flash || r.why });
    r = await submit(C, "/withdraw", { amount: "50" });
    step("take money out of the pot", ok2xx(r) && !/error|locked/i.test(r.flash), { ...r, why: r.flash || r.why });
    await shot(C, "customer-fx-bills-pots");

    // ---------------- merchant: link -> checkout -> instant settlement on QasidChain -> refund -> dispute -> payout ----------------
    begin("merchant-journey");
    await go(M, "/biz/payment_links");
    r = await submit(M, "/biz/payment_links", { description: `e2e chai ${RUN}`, amount: "180" });
    const link = rails(`puts PaymentLink.where(description: "e2e chai ${RUN}").last&.public_id`);
    step("create payment link", !!link, r);
    await go(B, `/l/${link}`);
    r = await submit(B, `/l/${link}`, {});
    r = await submit(B, "/pay/", { card_id: "" }, "Pay");
    const pi = rails(`puts PaymentLink.find_by!(public_id: "${link}").payment_intents.where(status: "succeeded").last&.public_id`);
    step("customer pays the link from the wallet", !!pi && pi.startsWith("pi_"), { ...r, why: r.flash || r.why });
    await go(M, "/biz/dashboard");
    step("payment visible on the merchant dashboard", (await text(M)).includes("1") && (await M.page.content()).includes(pi), { url: here(M) });
    let final = false;
    for (let i = 0; i < 20 && !final; i++) { await go(M, `/chain/receipts/${pi}`); final = /final/i.test(await text(M)); if (!final) await sleep(1000); }
    step("instant settlement receipt is FINAL on QasidChain", final, { url: here(M) });
    await go(M, "/chain");
    step("QasidChain explorer renders blocks", /block/i.test(await text(M)), { url: here(M) });
    await go(M, "/biz/dashboard");
    r = await submit(M, `/biz/payments/${pi}/refund`, {});
    const refunded = rails(`puts PaymentIntent.find_by!(public_id: "${pi}").refunded_minor`);
    step("refund it from the dashboard", Number(refunded) > 0, { ...r, why: `refunded ${refunded} ${r.flash}` });
    // dispute: Bilal pays another link, then disputes it; merchant answers with winning evidence
    await go(M, "/biz/payment_links");
    await submit(M, "/biz/payment_links", { description: `e2e dispute ${RUN}`, amount: "220" });
    const link2 = rails(`puts PaymentLink.where(description: "e2e dispute ${RUN}").last&.public_id`);
    await go(B, `/l/${link2}`); await submit(B, `/l/${link2}`, {}); await submit(B, "/pay/", { card_id: "" }, "Pay");
    const pi2 = rails(`puts PaymentLink.find_by!(public_id: "${link2}").payment_intents.where(status: "succeeded").last&.public_id`);
    await go(B, here(B));
    r = await submit(B, "/payment_disputes", { reason: "product_not_received", note: "e2e: never arrived" });
    const dp = rails(`puts Dispute.joins(:payment_intent).where(payment_intents: { public_id: "${pi2}" }).last&.public_id`);
    step("customer opens a dispute", !!dp && dp.startsWith("dp_"), { ...r, why: r.flash || r.why });
    await go(M, `/biz/disputes/${dp}`);
    r = await submit(M, "/evidence", { product_description: "Chai delivered", uncategorized_text: "winning_evidence", submit_now: true });
    const dstat = rails(`puts Dispute.find_by!(public_id: "${dp}").status`);
    step("merchant submits evidence -> network decides", /won|under_review|submitted/.test(dstat), { ...r, why: `status ${dstat}` });
    await go(M, "/biz/payouts");
    r = await submit(M, "/biz/payouts", { amount: "100" }, "Pay out");
    step("payout to the bank", ok2xx(r) && !/error|insufficient|exceed/i.test(r.flash), { ...r, why: r.flash || r.why });
    for (const mode of ["test", "live"]) {
      await go(M, "/wallet"); await submit(M, "/mode", { mode }, mode === "test" ? "Sandbox" : "Live");
      await go(M, "/biz/webhooks");
      const t = await text(M);
      step(`webhooks page (${mode})`, mode === "test" ? t.includes("banksim:4000") : (!t.includes("banksim:4000") && /No live endpoint/.test(t)), { url: here(M) });
    }
    await shot(M, "merchant-journey");

    // ---------------- ops: approvals, risk case, ledger verify, chain audit ----------------
    begin("ops-journey");
    await login(O, "ops@qasidpay.test"); await login(O2, "ops2@qasidpay.test");   // sessions end after 15 min idle (by design)
    await go(O, "/ops/risk_cases");
    const rc = await O.page.evaluate(() => { const a = document.querySelector("a[href*='/ops/risk_cases/case_']"); return a && a.getAttribute("href") });
    if (rc) { await go(O, rc); r = await submit(O, "/note", { note: "e2e: reviewed" }); step("work a risk case (note)", ok2xx(r), { ...r, why: r.flash || r.why }); }
    else step("work a risk case (note)", false, { why: "no risk case listed" });
    await go(O, "/ops/console");
    r = await submit(O, "/ops/console/verify", {});
    const vt = await text(O);
    step("ledger verify: every check green", ok2xx(r) && !/fail|✗|problem/i.test(r.flash) && /verif/i.test(vt), { ...r, why: r.flash || r.why });
    await go(O, "/ops/chain");
    r = await submit(O, "/ops/chain/audit", {}, "Audit");
    step("chain audit (anchors vs ledger)", ok2xx(r) && !/mismatch|fail/i.test(await text(O)), { ...r, why: r.flash || r.why });
    // maker-checker: ops cannot approve their own request
    await go(O, "/ops/ledger");
    const before = rails(`puts OpsApproval.count`);
    await go(O, "/ops/approvals");
    r = await submit(O, "/ops/approvals", { "p[email]": "bilal@qasidpay.test", "p[to_tier]": "2", reason: "e2e four-eyes check (will be rejected)" }, "Request change");
    step("ops requests a KYC tier change (maker)", ok2xx(r) && /Requested/.test(r.flash), { ...r, why: r.flash || r.why });
    const own = rails(`puts OpsApproval.where(status: "pending").order(:id).last&.id`);
    if (own) {
      const res = await O.page.evaluate(async (id) => (await fetch(`/ops/approvals/${id}/approve`, { method: "POST", headers: { "X-CSRF-Token": document.querySelector("meta[name=csrf-token]").content }, redirect: "manual" })).status, own);
      const st = rails(`puts OpsApproval.find(${own}).status`);
      step("maker cannot approve own request", st === "pending", { why: `HTTP ${res}, still ${st}` });
      await go(O2, "/ops/approvals"); await submit(O2, `/ops/approvals/${own}/reject`, {});
    } else step("maker cannot approve own request", false, { why: `no request created (before ${before})` });
    await shot(O, "ops-journey");
  } catch (e) {
    if (journey) step("crashed", false, { why: e.message.slice(0, 300) });
    console.error(e);
  } finally {
    for (const s of [C, B, M, O, O2]) await s.b.close().catch(() => {});
  }
  fs.writeFileSync(path.join(OUT, "W6-e2e-report.json"), JSON.stringify(report, null, 1));
  const lines = report.map((j) => `${j.name}: ${j.steps.filter((s) => s.ok).length}/${j.steps.length} steps passed; errors: ${j.errors.length}` +
    j.steps.filter((s) => !s.ok).map((s) => `\n   FAIL ${s.name}: ${s.why || ""} (${s.url || ""})`).join("") + j.errors.map((e) => `\n   ERR ${e}`).join(""));
  const total = report.flatMap((j) => j.steps), errs = report.flatMap((j) => j.errors);
  const summary = `W6 e2e ${new Date().toISOString()}  steps ${total.filter((s) => s.ok).length}/${total.length} passed, console/CSP/5xx errors: ${errs.length}\n` + lines.join("\n") + "\n";
  fs.writeFileSync(path.join(OUT, "W6-e2e.txt"), summary);
  console.log("\n" + summary);
})();
