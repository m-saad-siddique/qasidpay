// Screenshots of the RN-web PREVIEW (not a device): node web/shoot.js <outDir>
// NODE_PATH must point at a puppeteer-core install; Chrome is the system one. Every shot carries a
// visible "RN-web preview" label so nobody mistakes it for an emulator capture.
const puppeteer = require('puppeteer-core');
const path = require('path');
const fs = require('fs');

const out = process.argv[2] || 'shots';
fs.mkdirSync(out, {recursive: true});
const url = 'file://' + path.join(__dirname, 'dist/index.html');
const log = [];

async function label(page, theme) {
  await page.evaluate(t => {
    const d = document.createElement('div');
    d.textContent = `RN-web preview · ${t} · live-API data recorded`;
    d.setAttribute('style', 'position:fixed;right:6px;bottom:84px;z-index:99999;font:600 10px system-ui;padding:3px 7px;border-radius:8px;background:rgba(154,91,5,.92);color:#fff;pointer-events:none');
    document.body.appendChild(d);
  }, theme);
}

async function run(theme) {
  const browser = await puppeteer.launch({
    executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    userDataDir: path.join(require('os').tmpdir(), 'qp-w12-shoot-' + theme),
    args: ['--allow-file-access-from-files', '--no-first-run', '--no-default-browser-check', '--disable-extensions'],
    headless: true,
    timeout: 180000,
    protocolTimeout: 180000,
  });
  const page = await browser.newPage();
  await page.setViewport({width: 390, height: 844, deviceScaleFactor: 2, isMobile: true, hasTouch: true});
  await page.emulateMediaFeatures([{name: 'prefers-color-scheme', value: theme}]);
  page.on('console', m => m.type() === 'error' && log.push(`[${theme}] console: ${m.text()}`));
  page.on('pageerror', e => log.push(`[${theme}] pageerror: ${e.message}`));
  const shot = async name => {
    await new Promise(r => setTimeout(r, 450));
    await label(page, theme);
    await page.screenshot({path: path.join(out, `W12-${name}-${theme}.png`)});
    await page.evaluate(() => document.body.lastChild.remove());
    log.push(`[${theme}] shot ${name}`);
  };
  const tap = async (sel, n = 0) => {
    await page.waitForSelector(sel, {timeout: 6000});
    const els = await page.$$(sel);
    await els[n].click();
  };

  await page.goto(url + '?phase=new');
  await page.waitForSelector('[data-testid="signin"]');
  await shot('01-signin');

  await page.goto(url + '?phase=locked');
  await page.waitForSelector('[data-testid="home"]', {timeout: 10000});
  await shot('02-home');
  await tap('[data-testid="qa-send"]');
  await shot('03-send');
  await tap('[data-testid="send"] [role="button"][aria-label]:not([aria-label="Back"]):not([aria-label="Continue"])').catch(() => {});
  if (await page.$('[data-testid="amount"]')) {
    for (const k of ['1', '2', '5', '0', '0']) await tap(`[data-testid="key-${k}"]`);
    await shot('04-amount');
    await tap('[data-testid="amount-next"]');
    await shot('05-confirm');
  }
  await tap('[data-testid="tab-cards"]');
  await shot('06-cards');
  await tap('[data-testid="cards"] [aria-label^="Open"]').catch(() => {});
  if (await page.$('[data-testid="card-detail"]')) {
    await shot('07-card');
    await tap('[data-testid="reveal"]');
    await shot('08-card-revealed');
  }
  await tap('[data-testid="tab-pay"]');
  await shot('09-scan');
  await tap('[data-testid="tab-activity"]');
  await shot('10-activity');
  await tap('[data-testid="tab-more"]');
  await shot('11-more');
  for (const [id, name] of [['devices', '12-devices'], ['notifications', '13-notifications'], ['statements', '14-statements'], ['kyc', '15-kyc'], ['requests', '16-requests']]) {
    await tap('[data-testid="tab-more"]');
    await tap(`[data-testid="more-${id}"]`);
    await shot(name);
  }
  await tap('[data-testid="tab-home"]');
  await tap('[data-testid="tab-home"]');
  await tap('[data-testid="qa-receive"]');
  await shot('17-receive');
  await browser.close();
}

(async () => {
  for (const theme of ['light', 'dark']) await run(theme).catch(e => log.push(`[${theme}] FAILED: ${e.message}`));
  fs.writeFileSync(path.join(out, 'W12-screens.txt'), log.join('\n') + '\n');
  console.log(log.join('\n'));
})();
