// Dashboard screenshots (supporting illustrations only; raw-alerts.jsonl is the evidence).
// Runs on the host with Playwright (Chromium). Credentials come ONLY from environment
// variables so nothing secret is written into the repository:
//   DASH_URL=https://192.168.56.21 DASH_USER=admin DASH_PASS=... \
//   node experiment/dashboard_screenshots.js <outDir> <fromIso> <toIso> [agentId]
// Pages captured (each full page, 1600x1000 viewport):
//   01-threat-hunting-events   Threat Hunting > Events for the sensor agent, query rule.groups:shadowmatrix
//   02-threat-hunting-dashboard Threat Hunting dashboard panels, same filter
//   03-discover                Discover on wazuh-alerts-*, same query and time range
//   04-rules                   Server management > Rules filtered by "shadowmatrix"
//   05-cdb-lists               Server management > CDB lists
//   06-agent-sensor            The sensor agent's own overview page
// The agents overview list is deliberately NOT captured (it would show the out-of-scope Windows host agent).
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const [outDir, fromIso, toIso, agentId = '002'] = process.argv.slice(2);
const BASE = process.env.DASH_URL, USER = process.env.DASH_USER, PASS = process.env.DASH_PASS;
if (!outDir || !fromIso || !toIso || !BASE || !USER || !PASS) {
  console.error('usage: DASH_URL DASH_USER DASH_PASS env + args <outDir> <fromIso> <toIso> [agentId]');
  process.exit(2);
}
fs.mkdirSync(outDir, { recursive: true });
const g = `_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:'${fromIso}',to:'${toIso}'))`;
const q = `_q=(filters:!(),query:(language:kuery,query:'rule.groups:shadowmatrix'))`;
const pages = [
  ['01-threat-hunting-events', `/app/threat-hunting#/overview/?tab=general&tabView=discover&agentId=${agentId}&${g}&${q}`],
  ['02-threat-hunting-dashboard', `/app/threat-hunting#/overview/?tab=general&tabView=dashboard&agentId=${agentId}&${g}&${q}`],
  ['03-discover', `/app/data-explorer/discover#?_a=(discover:(columns:!(agent.name,rule.id,rule.description,rule.level),isDirty:!f,sort:!()),metadata:(indexPattern:'wazuh-alerts-*',view:discover))&${g}&${q}`],
  ['04-rules', `/app/rules#/manager/?tab=rules&search=shadowmatrix`],
  ['05-cdb-lists', `/app/rules#/manager/?tab=lists`],
  ['06-agent-sensor', `/app/endpoints-summary#/agents?tab=welcome&agent=${agentId}`],
];
const manifest = [];
(async () => {
  const browser = await chromium.launch({ headless: true });
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1600, height: 1000 }, timezoneId: 'UTC', locale: 'en-GB' });
  const page = await ctx.newPage();
  await page.goto(`${BASE}/app/login`, { waitUntil: 'domcontentloaded', timeout: 90000 });
  await page.fill('input[data-test-subj="user-name"]', USER);
  await page.fill('input[data-test-subj="password"]', PASS);
  await page.click('button[data-test-subj="submit"]');
  await page.waitForLoadState('networkidle', { timeout: 120000 }).catch(() => {});
  await page.waitForTimeout(8000);
  for (const [name, rel] of pages) {
    const url = `${BASE}${rel}`;
    try {
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 90000 });
      await page.waitForLoadState('networkidle', { timeout: 120000 }).catch(() => {});
      await page.waitForTimeout(12000);
      if (name.startsWith('01-') || name.startsWith('02-')) {
        // Threat Hunting ignores _q in the URL: type the query into the DQL bar.
        const box = page.locator('textarea[data-test-subj="queryInput"], input[data-test-subj="queryInput"], input[placeholder="Search"]').first();
        if (await box.count()) { await box.fill('rule.groups:shadowmatrix'); await box.press('Enter'); await page.waitForLoadState('networkidle', { timeout: 60000 }).catch(() => {}); await page.waitForTimeout(8000); }
      }
      const file = path.join(outDir, `${name}.png`);
      await page.screenshot({ path: file, fullPage: true });
      manifest.push({ name, url: rel, file: path.basename(file), capturedAtUtc: new Date().toISOString(), ok: true });
      console.log('captured', name);
    } catch (e) {
      manifest.push({ name, url: rel, ok: false, error: String(e).slice(0, 300) });
      console.log('FAILED', name, String(e).slice(0, 200));
    }
  }
  await browser.close();
  fs.writeFileSync(path.join(outDir, 'screenshots-manifest.json'), JSON.stringify({ base: BASE, from: fromIso, to: toIso, agentId, playwright: require('playwright/package.json').version, shots: manifest }, null, 2) + '\n');
})().catch((e) => { console.error(e); process.exit(1); });
