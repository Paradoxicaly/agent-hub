// Switching apps while the first app's details are still loading, in Chrome Headless Shell against the mock hub
// (page/dev). A late answer for the app the person left must never draw that app's dashboard in the new app's view.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const { PW_CORE, PW_CHROME } = process.env;
const skip = !PW_CORE || !PW_CHROME ? 'Set PW_CORE and PW_CHROME to run the headless browser flows.' : false;
const mock = join(fileURLToPath(new URL('..', import.meta.url)), 'page/dev/mock-server.mjs');

test('a late answer for the app the person left never shows its dashboard in the next app', { skip, timeout: 40_000 }, async (t) => {
  assert.equal(basename(PW_CHROME), 'chrome-headless-shell');
  const port = 4481;
  const child = spawn(process.execPath, [mock, '--port', String(port), '--token', 'tok', '--fast'], { stdio: ['ignore', 'pipe', 'inherit'] });
  t.after(() => child.kill());
  await once(child.stdout, 'data');
  const base = `http://127.0.0.1:${port}`;

  const { chromium } = createRequire(import.meta.url)(PW_CORE);
  const browser = await chromium.launch({ executablePath: PW_CHROME, headless: true });
  t.after(() => browser.close());
  const tab = await browser.newPage({ viewport: { width: 1280, height: 860 } });
  tab.setDefaultTimeout(8000);
  const errors = [];
  tab.on('pageerror', (e) => errors.push(e.message));
  // Gator's details answer slowly (TracVPN's took over 3 s in a real hub); Dex answers at once.
  let gatorAsked = 0;
  await tab.route('**/api/app/intercom-gator', async (route) => {
    gatorAsked++;
    await new Promise((r) => setTimeout(r, 1500));
    await route.continue().catch(() => {});
  });
  const drawn = [];
  tab.on('framenavigated', (f) => { if (f !== tab.mainFrame() && f.url().includes('/dev/dashboard/')) drawn.push({ at: Date.now(), app: f.url().split('/').pop() }); });

  await tab.goto(base + '/#t=tok');
  await tab.waitForSelector('.shell');
  await tab.evaluate(() => { location.hash = '#/app/intercom-gator'; });
  await tab.waitForTimeout(300); // Gator's details are on their way
  assert.ok(gatorAsked >= 1);
  const left = Date.now();
  await tab.evaluate(() => { location.hash = '#/app/intercom-dex'; });
  await tab.waitForTimeout(3500); // well past Gator's late answer
  assert.equal(await tab.evaluate(() => location.hash), '#/app/intercom-dex');
  const after = drawn.filter((d) => d.at >= left).map((d) => d.app);
  assert.ok(after.includes('intercom-dex'), `Dex's dashboard was drawn: ${after.join(', ')}`);
  assert.deepEqual(after.filter((a) => a !== 'intercom-dex'), [], `only Dex's dashboard after the switch: ${after.join(', ')}`);
  const src = await tab.locator('.dash-slot iframe').getAttribute('src');
  assert.match(src, /\/dev\/dashboard\/intercom-dex$/);
  assert.match(await tab.locator('#h-title').innerText(), /^DEX/);

  // Back to Gator: its own dashboard, once its details arrive.
  await tab.unroute('**/api/app/intercom-gator');
  await tab.evaluate(() => { location.hash = '#/app/intercom-gator'; });
  await tab.waitForFunction(() => /\/dev\/dashboard\/intercom-gator$/.test(document.querySelector('.dash-slot iframe')?.getAttribute('src') || ''));
  assert.deepEqual(errors, []);
});
