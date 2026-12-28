const { chromium } = require('playwright-core');
const { execFileSync } = require('node:child_process');
const W = require('node:path').resolve(__dirname, '..');
// A throwaway box serving webui/dist with TINYWEB_DEV_KEY=smoke-key, a small MP4
// Chromium can play, and a Chromium binary: see the usage line below.
// Usage: BOX=https://localhost:8650 CHROME=/path/to/chrome VIDEO=/path/tiny.mp4 node scripts/web-signin-proof.cjs
const S = require('node:os').tmpdir();
const BOX = process.env.BOX;
const phone = (...args) => execFileSync(W + '/node_modules/.bin/vite-node', [W + '/scripts/web-signin-phone.entry.ts', BOX, S + '/phone.json', ...args], { cwd: W, encoding: 'utf8' }).trim().split('\n').pop();
(async () => {
  console.log(phone('found'));
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  const page = await (await browser.newContext({ ignoreHTTPSErrors: true })).newPage();
  const begins = [];
  page.on('request', r => { if (r.url().includes('/web/signin/begin')) begins.push(JSON.parse(r.postData())); });
  await page.goto(BOX + '/dev.html');
  await page.getByLabel('Developer key').fill('smoke-key');
  await page.getByRole('button', { name: 'Open' }).click();
  await page.goto(BOX + '/upload.html');
  await page.getByAltText('Sign-in code for your phone').waitFor({ timeout: 15000 });
  console.log(phone('approve', JSON.stringify(begins[begins.length - 1])));
  await page.getByText('Signed in as').waitFor({ timeout: 15000 });
  console.log('page:', (await page.getByText('Signed in as').textContent()).trim());
  await page.setInputFiles('input[type=file]', process.env.VIDEO);
  await page.getByPlaceholder('Title').fill('Test Pattern');
  await page.getByRole('button', { name: 'Add to the Living Room' }).click();
  const status = page.getByRole('status');
  await page.waitForFunction(() => /Added|could|not|denied|refused|answered/i.test(document.querySelector('[role=status]')?.textContent || ''), null, { timeout: 30000 });
  console.log('status:', await status.textContent());
  await page.getByRole('listitem').first().waitFor({ timeout: 5000 }).catch(() => {});
  console.log('listed on page:', await page.getByRole('listitem').allTextContents());
  console.log(phone('items'));
  // A reload stays signed in; signing out ends it.
  await page.reload();
  await page.getByText('Signed in as').waitFor({ timeout: 15000 });
  console.log('still signed in after reload');
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByAltText('Sign-in code for your phone').waitFor({ timeout: 15000 });
  console.log('signed out: QR shown again');
  await page.screenshot({ path: S + '/web-signin-after-signout.png' });
  await browser.close();
})().catch(e => { console.error('FAILED', e.message); process.exit(1); });
