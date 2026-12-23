// End-to-end check of browser autofill in Chrome or Firefox, through the real
// native messaging host, against the test bridge
// (src-tauri/examples/autofill_bridge.rs) over a throwaway vault. Nothing
// touches your browser profile or your vault: the browser runs with a
// temporary profile, and finds the host manifest in a temporary folder. It,
// the host and the bridge run with a temporary home folder, so an SSH Key
// Manager running on this machine keeps its endpoint file. Not on Windows,
// which has no such home: quit the app there first.
//
//   cargo build -p sshkm-app --example autofill_bridge && pnpm extension:build
//   node extension/e2e.mjs [path to Chrome] [folder for screenshots]
//   node extension/e2e.mjs --firefox [path to Firefox] [folder for screenshots]
//
// The Firefox run is for macOS: Firefox reads host manifests only from the
// user's folders, and the test moves those with CFFIXED_USER_HOME.
//
// On macOS the host is copied to the temporary profile first: macOS keeps
// browsers out of ~/Documents, ~/Desktop and ~/Downloads, and a host started
// from there hangs before its first instruction.

import { spawn, spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { existsSync } from 'node:fs';
import { copyFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import puppeteer from 'puppeteer-core';
import encodeQR from 'qr';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const firefox = process.argv.includes('--firefox');
const [executable, shots = null] = process.argv.slice(2).filter((arg) => arg !== '--firefox');
const browserPath =
  executable ??
  (firefox
    ? '/Applications/Firefox.app/Contents/MacOS/firefox'
    : '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome');
const EXTENSION_ID = 'lkmgdcanagjeajepncgokapkbihahddb';
const FIREFOX_ID = 'autofill@sshkeymanager.dev';
// Firefox gives each install a random UUID for its moz-extension:// pages;
// the test profile fixes it.
const FIREFOX_UUID = '5e7c1a2b-3d4f-4a6b-8c9d-0e1f2a3b4c5d';
const EXTENSION_URL = firefox
  ? `moz-extension://${FIREFOX_UUID}`
  : `chrome-extension://${EXTENSION_ID}`;
const HOST = 'dev.sshkeymanager.autofill';
const exe = process.platform === 'win32' ? '.exe' : '';

let failures = 0;
function check(what, ok, detail = '') {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}${detail ? ` (${detail})` : ''}`);
  if (!ok) failures += 1;
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
/** The extension's menu or banner: a plain element, shown as a popover. */
const SURFACE = 'html > div:popover-open';
/** A choice in the menu or banner counts only once it has been in place this long. */
const SETTLE = 600;

// A site with a login form; a sent form lands on /welcome.
const LOGIN = `<!doctype html><title>Sign in</title>
<form action="/welcome" method="post" style="display:grid;gap:8px;width:280px;margin:40px">
  <input id="username" name="username" autocomplete="username" placeholder="Username">
  <input id="password" name="password" type="password" autocomplete="current-password" placeholder="Password">
  <button id="submit">Sign in</button>
</form>`;
// The first step of a two-step sign-in, and a newsletter's email field.
const EMAIL_STEP = `<!doctype html><title>Sign in</title>
<form action="/login" style="display:grid;gap:8px;width:280px;margin:40px">
  <input id="email" name="email" type="email" autocomplete="username" placeholder="Email">
  <button>Next</button>
</form>`;
const NEWSLETTER = `<!doctype html><title>News</title>
<form action="/subscribe" class="newsletter" style="display:grid;gap:8px;width:280px;margin:40px">
  <input id="email" name="email" type="email" placeholder="Email">
  <button>Subscribe</button>
</form>`;
// A sign-up: a new password, marked so.
const SIGN_UP = `<!doctype html><title>Create account</title>
<form action="/welcome" method="post" style="display:grid;gap:8px;width:280px;margin:40px">
  <input id="email" name="email" type="email" autocomplete="username" placeholder="Email">
  <input id="new" name="password" type="password" autocomplete="new-password" placeholder="Password">
  <button>Create account</button>
</form>`;
// The second step of a sign-in: a 2FA code in one field, or a digit a field.
// The split one keeps its digits as a page's framework does: by the field
// that has the focus, and a moment after each key.
const CODE_STEP = `<!doctype html><title>Two-factor</title>
<form action="/welcome" method="post" style="display:grid;gap:8px;width:280px;margin:40px">
  <label for="code">Authentication code</label>
  <input id="code" name="otp" inputmode="numeric" autocomplete="one-time-code" maxlength="6">
  <button>Verify</button>
</form>`;
const SPLIT_STEP = `<!doctype html><title>Two-factor</title>
<form style="width:280px;margin:40px">
  <p>Enter the 6-digit code</p>
  <div id="digits" style="display:flex;gap:8px">
    ${'<input inputmode="numeric" style="width:32px;height:40px;text-align:center">'.repeat(6)}
  </div>
  <output></output>
</form>
<script>
  const fields = [...document.querySelectorAll('#digits input')];
  const digits = [];
  let active = -1;
  fields.forEach((field, at) => {
    field.addEventListener('focus', () => setTimeout(() => { active = at; }));
    field.addEventListener('input', () => {
      digits[active] = field.value;
      document.querySelector('output').textContent = digits.join('');
    });
  });
</script>`;
// Setting 2FA up: a link for an app, a key to type into one, a QR code; the
// site then asks for the first code.
const SHOP_SECRETS = [
  'KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU',
  'MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK',
  'NBSWY3DPEB3W64TMNBSWY3DPEB3W64TM',
  'ONSWG4TFOQZXEZLUONSWG4TFOQZXEZLU',
  'PFXXKIDGN5XTEMZVPFXXKIDGN5XTEMZV',
  'OB2XE5DPMYQGCZDBOB2XE5DPMYQGCZDB',
  'MNQXE33OMFWXE33NMNQXE33OMFWXE33N',
];
const shopSetup = (secret, account) =>
  `otpauth://totp/Shop:${account}?secret=${secret}&issuer=Shop`;
const setUp = (what) => `<!doctype html><title>Security</title>
<div style="width:360px;margin:40px;display:grid;gap:12px">
  <h1 style="font:600 18px system-ui">Set up your authenticator app</h1>
  ${what}
  <label>Code from the app <input id="code" autocomplete="one-time-code" maxlength="6"></label>
</div>`;
// QR codes as pages draw them: an image, a canvas, and inline SVG whose
// colours come from a style sheet, light on dark.
const qrPicture = Buffer.from(encodeQR(shopSetup(SHOP_SECRETS[3], 'lea'), 'gif', { scale: 4 }));
const qrModules = JSON.stringify(encodeQR(shopSetup(SHOP_SECRETS[4], 'lea'), 'raw'));
const qrRows = encodeQR(shopSetup(SHOP_SECRETS[5], 'lea'), 'raw');
const qrShapes = qrRows
  .flatMap((row, y) => row.flatMap((dark, x) => (dark ? [`M${x} ${y}h1v1h-1z`] : [])))
  .join('');
const qrDrawn = `<svg viewBox="0 0 ${qrRows.length} ${qrRows.length}" width="200" height="200"><path d="${qrShapes}"/></svg>`;
// Logos of two shades, each its own: what a QR code is told from only by reading it.
const logos = [1, 2, 3, 4, 5, 6]
  .map(
    (at) =>
      `<svg viewBox="0 0 12 12" width="72" height="72"><rect width="12" height="12" fill="#fff"/><path d="M0 0h${at + 2}v12h-${at + 2}z"/></svg>`,
  )
  .join('');
const PAGES = {
  // A see-through code on a see-through tint, after the logos of some apps.
  '/setup-qr-tinted': setUp(`<div>${logos}</div>
    <div style="background:rgba(0,0,0,.05);width:200px">${qrDrawn}</div>`),
  // The key at once, whose it is only in the code that comes up later.
  '/setup-late': setUp(`<p id="key">${SHOP_SECRETS[6]}</p><div id="late" style="width:180px"></div>
    <script>setTimeout(() => { document.querySelector('#late').innerHTML =
      ${JSON.stringify(encodeQR(shopSetup(SHOP_SECRETS[6], 'lea'), 'svg'))}; }, 2500);</script>`),
  '/setup-qr-image': setUp('<img src="/qr.gif" width="180" height="180" alt="">'),
  '/setup-qr-canvas': setUp(`<canvas id="qr" style="width:180px"></canvas><script>
    const rows = ${qrModules}, canvas = document.querySelector('#qr');
    canvas.width = canvas.height = rows.length * 4;
    const context = canvas.getContext('2d');
    context.fillStyle = '#fff';
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.fillStyle = '#1d4ed8';
    rows.forEach((row, y) => row.forEach((dark, x) => dark && context.fillRect(x * 4, y * 4, 4, 4)));
  </script>`),
  '/setup-qr-svg': setUp(`<style>body { background: #111; color: #eee } .code { fill: #eee }</style>
    <svg viewBox="0 0 ${qrRows.length} ${qrRows.length}" width="200" height="200"><path class="code" d="${qrShapes}"/></svg>`),
  // One for something else, and one of another site's, which a page can't read.
  '/setup-qr-other':
    setUp(`<div style="width:180px">${encodeQR('https://apps.example.com', 'svg')}</div>
    <img src="//127.0.0.1:PORT/qr.gif" width="180" height="180" alt="">`),
  '/setup-link': setUp(`<a href="${shopSetup(SHOP_SECRETS[0], 'mia')}">Open in the app</a>`),
  // The key comes up only once asked for, in groups.
  '/setup-key': setUp(`<button id="manual">Can’t scan the code?</button><p id="key"></p>
    <script>document.querySelector('#manual').onclick = () => {
      document.querySelector('#key').textContent = '${SHOP_SECRETS[1].match(/.{4}/g).join(' ').toLowerCase()}';
    };</script>`),
  '/setup-qr': setUp(
    `<div style="width:180px">${encodeQR(shopSetup(SHOP_SECRETS[2], 'nina'), 'svg')}</div>`,
  ),
  '/two-factor': CODE_STEP,
  '/two-factor-split': SPLIT_STEP,
  '/welcome': '<!doctype html><h1>Welcome</h1>',
  '/signup': SIGN_UP,
  '/email': EMAIL_STEP,
  '/newsletter': NEWSLETTER,
  // A sign-in that fails: the form comes back, empty.
  '/again': LOGIN.replace('action="/welcome"', 'action="/again"'),
};
const server = createServer((request, response) => {
  response.setHeader('content-type', 'text/html; charset=utf-8');
  const path = new URL(request.url ?? '/', 'http://e2e').pathname;
  if (path === '/qr.gif') {
    response.setHeader('content-type', 'image/gif');
    response.end(qrPicture);
    return;
  }
  // A strict page: the extension's own drawing isn't bound by its rules.
  if (path === '/setup-qr-svg') {
    response.setHeader('content-security-policy', "default-src 'none'; style-src 'unsafe-inline'");
  }
  response.end((PAGES[path] ?? LOGIN).replace('PORT', String(server.address().port)));
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
const site = `http://127.0.0.1:${port}`;
// Another site, whose two logins have 2FA.
const otpSite = `http://two-factor.localhost:${port}`;
// One more, whose login gets its 2FA from the page.
const shopSite = `http://shop.localhost:${port}`;
const OTP_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

/** The codes of `secret` (base32) around now: this one, the one before and the next. */
function codesNow(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...secret].map((c) => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => Number.parseInt(byte, 2)));
  const step = Math.floor(Date.now() / 30_000);
  return [step, step - 1, step + 1].map((counter) => {
    const message = Buffer.alloc(8);
    message.writeBigUInt64BE(BigInt(counter));
    const mac = createHmac('sha1', key).update(message).digest();
    const at = mac[19] & 15;
    return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, '0');
  });
}

const profile = await mkdtemp(join(tmpdir(), 'sshkm-e2e-'));
// A home folder of the test's own, for the bridge, the browser and the host
// it starts: the app's data folder, with the endpoint file, is in it.
const home = join(profile, 'home');
await mkdir(home);
const env = {
  ...process.env,
  HOME: home,
  XDG_DATA_HOME: join(home, '.local/share'),
};

// The bridge, with one saved login for the site.
const bridge = spawn(
  join(root, `target/debug/examples/autofill_bridge${exe}`),
  [
    ...['--login', site, 'alice', 's3cret'],
    ...['--entry', 'Shop', shopSite, 'mia', 'mia-pass'],
    ...['--entry', 'Shop', shopSite, 'lea', 'lea-pass'],
    ...['--otp-entry', 'Corp', otpSite, 'zoe', 'zoe-pass', OTP_SECRET],
    ...[
      '--otp-entry',
      'Corp admin',
      otpSite,
      'adam',
      'adam-pass',
      'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    ],
  ],
  { stdio: ['pipe', 'pipe', 'inherit'], env },
);
const events = [];
const waiters = [];
createInterface({ input: bridge.stdout }).on('line', (line) => {
  const event = JSON.parse(line);
  event.at = Date.now();
  events.push(event);
  for (const waiter of [...waiters]) waiter(event);
});
function next(name, timeout = 15_000, what = undefined) {
  const fits = (e) => e.event === name && !e.seen && (what === undefined || e.what === what);
  return new Promise((resolve, reject) => {
    const found = events.find(fits);
    if (found) {
      found.seen = true;
      return resolve(found);
    }
    const timer = setTimeout(() => reject(new Error(`no ${name} from the bridge`)), timeout);
    waiters.push(function waiter(event) {
      if (!fits(event)) return;
      event.seen = true;
      clearTimeout(timer);
      waiters.splice(waiters.indexOf(waiter), 1);
      resolve(event);
    });
  });
}
async function bridgeSays(command, answer) {
  bridge.stdin.write(`${command}\n`);
  return next(answer);
}
await next('ready');
if (process.platform !== 'win32') {
  const data =
    process.platform === 'darwin' ? join(home, 'Library/Application Support') : env.XDG_DATA_HOME;
  if (!existsSync(join(data, 'dev.sshkeymanager.desktop/browser-endpoint'))) {
    bridge.stdin.end('quit\n');
    throw new Error('the bridge didn’t use the temporary home folder');
  }
}

// Chrome reads host manifests from its profile too. Firefox only from the
// user's folders, which on macOS it finds by CFFIXED_USER_HOME.
const manifests = firefox
  ? join(home, 'Library/Application Support/Mozilla/NativeMessagingHosts')
  : join(profile, 'NativeMessagingHosts');
await mkdir(manifests, { recursive: true });
const host = join(profile, `sshkm-app${exe}`);
await copyFile(join(root, `target/debug/sshkm-app${exe}`), host);
await writeFile(
  join(manifests, `${HOST}.json`),
  JSON.stringify({
    name: HOST,
    description: 'SSH Key Manager (test)',
    path: host,
    type: 'stdio',
    ...(firefox
      ? { allowed_extensions: [FIREFOX_ID] }
      : { allowed_origins: [`chrome-extension://${EXTENSION_ID}/`] }),
  }),
);

const viewport = { width: 900, height: 640 };
const browser = firefox
  ? await puppeteer.launch({
      browser: 'firefox',
      executablePath: browserPath,
      headless: true,
      userDataDir: join(profile, 'firefox'),
      extraPrefsFirefox: {
        'extensions.webextensions.uuids': JSON.stringify({ [FIREFOX_ID]: FIREFOX_UUID }),
      },
      // MOZ_REMOTE_ALLOW_SYSTEM_ACCESS lets the test open moz-extension:// pages.
      env: { ...env, CFFIXED_USER_HOME: home, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
      defaultViewport: viewport,
    })
  : await puppeteer.launch({
      executablePath: browserPath,
      headless: true,
      pipe: true,
      env,
      userDataDir: profile,
      enableExtensions: [join(root, 'extension/dist/chromium')],
      defaultViewport: viewport,
    });
if (firefox) await browser.installExtension(join(root, 'extension/dist/firefox'));

/**
 * Waits until the app brings up its windows for the browser again: it
 * brings up at most `MAX_UNLOCKS` (5) a minute.
 */
async function windowsLeft() {
  const recent = events.filter((e) => e.event === 'unlock' || e.event === 'show').slice(-5);
  if (recent.length < 5) return;
  await sleep(Math.max(0, recent[0].at + 61_000 - Date.now()));
}

async function shot(page, name) {
  if (shots) await page.screenshot({ path: join(shots, `${name}.png`) });
}

async function extensionPage(path) {
  const page = await browser.newPage();
  const url = `${EXTENSION_URL}/${path}`;
  if (!firefox) {
    await page.goto(url);
    return page;
  }
  // The page loads in the extension's process, and Puppeteer never hears
  // that the navigation finished: ask the page itself until it's there.
  // Asking while the tab changes process fails, so failures are tried again.
  page.goto(url).catch(() => undefined);
  const loaded = (url) => location.href === url && document.readyState === 'complete';
  for (const deadline = Date.now() + 15_000; ; await sleep(100)) {
    if (await page.evaluate(loaded, url).catch(() => false)) return page;
    if (Date.now() > deadline) throw new Error(`${path} didn't load`);
  }
}

async function popupText() {
  const page = await extensionPage('popup.html');
  await page.waitForFunction(() => !document.querySelector('.spinner'), { timeout: 15_000 });
  const text = await page.$eval('#app', (app) => app.textContent ?? '');
  await shot(page, `popup-${text.slice(15, 30).replace(/\W+/g, '-')}`);
  await page.close();
  return text;
}

/**
 * When the pairing's keys last changed, from the extension's IndexedDB;
 * with `set`, first makes it that time.
 */
async function pairingKeysAt(set = undefined) {
  // The connect page sends no sealed request, so it changes no keys itself.
  const page = await extensionPage('connect.html');
  const at = await page.evaluate(
    (set) =>
      new Promise((resolve, reject) => {
        const open = indexedDB.open('sshkm-autofill', 1);
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          const store = open.result.transaction('pairing', 'readwrite').objectStore('pairing');
          const get = store.get('current');
          get.onsuccess = () => {
            const pairing = get.result;
            if (set === null) return resolve(pairing.keysAt ?? pairing.pairedAt);
            const put = store.put({ ...pairing, keysAt: set }, 'current');
            put.onsuccess = () => resolve(set);
            put.onerror = () => reject(put.error);
          };
        };
      }),
    set ?? null,
  );
  await page.close();
  return at;
}

/** Waits until a menu or banner of the extension is on the page. */
async function surface(page, timeout = 10_000) {
  try {
    await page.waitForSelector(SURFACE, { timeout });
    return true;
  } catch {
    return false;
  }
}

/**
 * The popup as the toolbar button opens it over `page`, so that it sees the
 * page's address (`activeTab`). Only Chrome lets a test press that button.
 */
async function popupOver(page) {
  const extension = (await browser.extensions()).get(EXTENSION_ID);
  await page.bringToFront();
  await page.triggerExtensionAction(extension);
  const target = await browser.waitForTarget((t) => t.url() === `${EXTENSION_URL}/popup.html`, {
    timeout: 10_000,
  });
  return target.asPage();
}

async function signIn(page, username, password) {
  await page.goto(`${site}/login`);
  await page.click('#username', { clickCount: 3 });
  await page.keyboard.type(username);
  await page.click('#password', { clickCount: 3 });
  await page.keyboard.type(password);
  await Promise.all([page.waitForNavigation(), page.click('#submit')]);
}

/** The extension page at `path` that the extension opened in a tab of its own, or null. */
async function opened(path, timeout = 10_000) {
  let seen = [];
  for (const deadline = Date.now() + timeout; Date.now() < deadline; await sleep(200)) {
    // Firefox's extension pages say about:blank to Puppeteer: ask each page.
    const pages = await browser.pages();
    seen = await Promise.all(
      pages.map((page) => page.evaluate(() => location.href).catch(() => page.url())),
    );
    const found = pages[seen.indexOf(`${EXTENSION_URL}/${path}`)];
    if (found) return found;
  }
  console.log(`  ${path} not among: ${seen.join(', ')}`);
  return null;
}

/** Clicks the banner's main button: the last button, at its bottom right. */
async function clickBannerSave(page) {
  await sleep(SETTLE);
  const box = await page.$eval(SURFACE, (host) => {
    const r = host.getBoundingClientRect();
    return { right: r.right, bottom: r.bottom };
  });
  await page.mouse.click(box.right - 14 - 22, box.bottom - 12 - 15);
}

try {
  check('the popup asks to connect', (await popupText()).includes('Connect this browser'));

  // Pairing: the code on the page is the one the app is asked about.
  const connect = await extensionPage('connect.html');
  await connect.waitForSelector('button.primary');
  await shot(connect, 'connect-intro');
  await connect.click('button.primary');
  const pairing = await next('pairing');
  await connect.waitForSelector('.code');
  const shown = await connect.$eval('.code', (code) => code.textContent?.replace(/\s/g, ''));
  await shot(connect, 'connect-code');
  check('the page and the app show the same code', shown === pairing.code, shown);
  await connect.waitForSelector('h1.success', { timeout: 15_000 });
  await shot(connect, 'connect-done');
  check('pairing completes', true);
  await connect.close();
  check('the popup says connected', (await popupText()).includes('Connected'));

  // Filling: the menu under the field, chosen with the keyboard. It opens
  // on the user's click, not on the page's own `focus()`.
  const page = await browser.newPage();
  await page.goto(`${site}/login`);
  await page.focus('#password');
  check("the page's own focus opens no menu", !(await surface(page, 2500)));
  await page.click('#password');
  check('the menu opens on a login field', await surface(page));
  await shot(page, 'menu');
  await page.keyboard.press('ArrowDown');
  await sleep(SETTLE);
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.querySelector('#password').value !== '', {
    timeout: 10_000,
  });
  const filled = await page.evaluate(() => [
    document.querySelector('#username').value,
    document.querySelector('#password').value,
  ]);
  check(
    'the picked login fills both fields',
    filled.join('/') === 'alice/s3cret',
    filled.join('/'),
  );
  const asked = await next('fill');
  check(
    'the app asked before filling, naming the login and the page',
    asked.site === site && asked.username === 'alice',
    JSON.stringify(asked),
  );

  // Nothing for another host, not even one that is the same machine.
  const other = await browser.newPage();
  await other.goto(`http://localhost:${port}/login`);
  await other.click('#password');
  check('another host gets no menu', !(await surface(other, 2500)));
  await other.close();

  // Keys a day old change at the next request; filling goes on with the new ones.
  const keysAt = await pairingKeysAt(Date.now() - 2 * 86_400_000);
  await page.goto(`${site}/login`);
  await sleep(11_000); // past the background's 10-second cache of logins
  await page.click('#password');
  await next('keys'); // the app keeps the browser's next keys
  await next('keys'); // and makes them its current ones on their first use
  check('day-old keys change', (await pairingKeysAt()) > keysAt);
  await page.goto(`${site}/login`);
  await page.click('#password');
  check('the menu opens with the new keys', await surface(page));
  await page.keyboard.press('ArrowDown');
  await sleep(SETTLE);
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.querySelector('#password').value !== '', {
    timeout: 10_000,
  });
  check(
    'an allowed login fills again without asking',
    !events.some((e) => e.event === 'fill' && !e.seen),
  );

  // A sign-in with 2FA. The menu lists the site's logins; the second is picked.
  const second = await browser.newPage();
  await second.goto(`${otpSite}/login`);
  await second.click('#password');
  await surface(second);
  await second.keyboard.press('ArrowDown');
  await second.keyboard.press('ArrowDown');
  await sleep(SETTLE);
  await second.keyboard.press('Enter');
  await second.waitForFunction(() => document.querySelector('#password').value !== '', {
    timeout: 10_000,
  });
  const chosen = await second.$eval('#username', (input) => input.value);
  const secret = chosen === 'zoe' ? OTP_SECRET : 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const both = await next('fill');
  check('the question says that a yes covers the 2FA code', both.otp === true, chosen);
  await second.waitForSelector(SURFACE, { hidden: true });
  await Promise.all([second.waitForNavigation(), second.click('#submit')]);

  // Its next page asks for the code: that login first, and no second question.
  await second.goto(`${otpSite}/two-factor`);
  await second.focus('#code');
  check("the page's own focus opens no menu for a code", !(await surface(second, 1500)));
  await second.click('#code');
  check('the menu opens on a field for a 2FA code', await surface(second));
  await shot(second, 'menu-code');
  check(
    'nothing is filled before a choice, and the page finds no login in the menu',
    await second.evaluate(
      (name) => document.querySelector('#code').value === '' && !window.find(name),
      chosen,
    ),
  );
  await second.keyboard.press('ArrowDown');
  await sleep(SETTLE);
  await second.keyboard.press('Enter');
  await second.waitForFunction(() => document.querySelector('#code').value !== '', {
    timeout: 10_000,
  });
  const code = await second.$eval('#code', (input) => input.value);
  check('the login filled before is first, and its code fills', codesNow(secret).includes(code));
  check('the code needs no second question', !events.some((e) => e.event === 'fill' && !e.seen));
  check('the form isn’t sent by itself', second.url() === `${otpSite}/two-factor`);

  // One field for each digit.
  await second.goto(`${otpSite}/two-factor-split`);
  await second.click('#digits input');
  await surface(second);
  await shot(second, 'menu-code-split');
  await second.keyboard.press('ArrowDown');
  await sleep(SETTLE);
  await second.keyboard.press('Enter');
  await second
    .waitForFunction(() => document.querySelector('output').textContent.length === 6, {
      timeout: 5000,
    })
    .catch(() => undefined);
  const split = await second.evaluate(() => [
    [...document.querySelectorAll('#digits input')].map((field) => field.value).join(''),
    document.querySelector('output').textContent,
  ]);
  check(
    'a code split over fields fills each, and the page keeps every digit',
    codesNow(secret).includes(split[0]) && split[0] === split[1],
    split.join('/'),
  );

  // The popup over that page: the code of the login allowed there, and a
  // button for the other one's.
  if (!firefox) {
    const popup = await popupOver(second);
    await popup.waitForSelector('.login-code .btn', { timeout: 10_000 });
    await popup.waitForFunction(() => document.querySelectorAll('.login-code .btn').length === 2);
    await shot(popup, 'popup-codes');
    const rows = await popup.$$eval('.login', (all) =>
      all.map((row) => ({
        name: row.querySelector('.login-main').textContent,
        code: row.querySelector('.digits')?.textContent.replace(' ', '') ?? null,
      })),
    );
    check(
      'the popup shows the code allowed already, and only that one',
      codesNow(secret).includes(rows.find((row) => row.name === chosen)?.code) &&
        rows.filter((row) => row.code).length === 1,
      JSON.stringify(rows.map((row) => row.name)),
    );
    // The button asks in the app; then the code shows there too.
    await popup.evaluate(() => {
      const ask = [...document.querySelectorAll('.login-code')].find(
        (line) => !line.querySelector('.digits'),
      );
      ask.querySelector('button').click();
    });
    const asked = await next('fill');
    check('Show 2FA code asks in the app', asked.otp === true && asked.username !== chosen);
    await popup.waitForFunction(() => document.querySelectorAll('.digits').length === 2, {
      timeout: 10_000,
    });
    await shot(popup, 'popup-codes-both');
    await popup.close().catch(() => undefined);
  }
  await second.close();

  // 2FA set up with a link: saved to the login the link names, then its first
  // code fills.
  const shop = await browser.newPage();
  const otpOf = async (username) => {
    const { entries } = await bridgeSays('entries', 'entries');
    return entries.find((e) => e.url === shopSite && e.username === username)?.otp ?? '';
  };
  await shop.goto(`${shopSite}/setup-link`);
  check('a 2FA setup link on a page gets the banner', await surface(shop));
  await sleep(SETTLE);
  await shot(shop, 'banner-setup-link');
  check('nothing is saved before a choice', (await otpOf('mia')) === '');
  await clickBannerSave(shop);
  await next('changed', 15_000, 'entries');
  check('Save puts it in the login it names', (await otpOf('mia')).includes(SHOP_SECRETS[0]));
  await sleep(SETTLE);
  await shot(shop, 'banner-setup-saved');
  await clickBannerSave(shop);
  const first = await next('fill');
  check('its first code is asked about as any other', first.otp === true);
  await shop.waitForFunction(() => document.querySelector('#code').value !== '', {
    timeout: 10_000,
  });
  check(
    'and fills the page’s field',
    codesNow(SHOP_SECRETS[0]).includes(await shop.$eval('#code', (input) => input.value)),
  );

  // Another one, as a key: replacing the first is asked about on its own.
  await shop.goto(`${shopSite}/setup-key`);
  check('no banner while the page shows no key', !(await surface(shop, 2500)));
  await shop.click('#manual');
  check('a 2FA setup key on a page gets the banner', await surface(shop));
  await sleep(SETTLE);
  await clickBannerSave(shop);
  await sleep(SETTLE);
  await shot(shop, 'banner-setup-replace');
  check('Save replaces no 2FA by itself', (await otpOf('mia')).includes(SHOP_SECRETS[0]));
  await clickBannerSave(shop);
  await next('changed', 15_000, 'entries');
  check('Replace does', (await otpOf('mia')).includes(SHOP_SECRETS[1]));

  // A QR code is noticed without the popup, however the page draws it.
  await shop.goto(`${shopSite}/setup-qr-other`);
  check('no banner for other QR codes, nor another site’s', !(await surface(shop, 5000)));
  for (const kind of ['tinted', 'canvas', 'svg', 'image']) {
    await shop.goto(`${shopSite}/setup-qr-${kind}`);
    check(`a 2FA QR code gets the banner by itself (${kind})`, await surface(shop));
    await sleep(SETTLE);
    await shot(shop, `banner-setup-qr-${kind}`);
  }
  await clickBannerSave(shop);
  await next('changed', 15_000, 'entries');
  check('and Save puts it in the login it names', (await otpOf('lea')).includes(SHOP_SECRETS[3]));

  // A key at first, and the code that says whose it is after the banner came;
  // both are gone when the user saves.
  await shop.goto(`${shopSite}/setup-late`);
  check('a key gets the banner before its QR code is there', await surface(shop, 2400));
  await shop.waitForSelector('#late svg', { timeout: 10_000 });
  await sleep(4000);
  await shot(shop, 'banner-setup-late');
  await shop.evaluate(() => {
    for (const id of ['key', 'late']) document.querySelector(`#${id}`).remove();
  });
  await clickBannerSave(shop);
  await sleep(SETTLE);
  await shot(shop, 'banner-setup-gone');
  const [mia, lea] = [await otpOf('mia'), await otpOf('lea')];
  check(
    'a key the page shows no more isn’t saved without asking',
    ![mia, lea].some((otp) => otp.includes(SHOP_SECRETS[6])),
  );
  await clickBannerSave(shop);
  await sleep(SETTLE);
  await clickBannerSave(shop);
  await next('changed', 15_000, 'entries');
  check(
    'and then goes to the login the QR code named',
    (await otpOf('lea')).includes(SHOP_SECRETS[6]) && (await otpOf('mia')) === mia,
  );

  // The popup reads a QR code off the page, once asked to.
  if (!firefox) {
    await shop.goto(`${shopSite}/setup-qr`);
    const popup = await popupOver(shop);
    await popup.waitForSelector('.add-2fa .btn', { timeout: 10_000 });
    await popup.click('.add-2fa .btn');
    await popup.click('.otp-form .wide');
    await popup.waitForFunction(
      () =>
        document.querySelector('.found').textContent ||
        document.querySelector('.otp-form .problem').textContent,
      { timeout: 10_000 },
    );
    const said = await popup.$eval('.found', (line) => line.textContent);
    check('the popup reads the QR code the tab shows', said.includes('Shop, nina'), said);
    await popup.select('.otp-form select', 'new');
    await shot(popup, 'popup-add-2fa');
    await popup.click('.otp-form [type=submit]');
    await next('changed', 15_000, 'entries');
    check('and saves it as a new login', (await otpOf('nina')).includes(SHOP_SECRETS[2]));
    await popup.waitForFunction(() => document.querySelectorAll('.login').length === 3, {
      timeout: 10_000,
    });
    await shot(popup, 'popup-added-2fa');
    await popup.close().catch(() => undefined);
    // The page asks for the first code: the banner there offers to fill it.
    await shop.bringToFront();
    check('the page then gets the offer to fill the first code', await surface(shop));
    await sleep(SETTLE);
    await shot(shop, 'banner-setup-scanned');
    await clickBannerSave(shop);
    await next('fill');
    await shop.waitForFunction(() => document.querySelector('#code').value !== '', {
      timeout: 10_000,
    });
    check(
      'and the code is that of the scanned 2FA',
      codesNow(SHOP_SECRETS[2]).includes(await shop.$eval('#code', (input) => input.value)),
    );
  }
  await shop.close();
  const before = (await bridgeSays('entries', 'entries')).entries.length;

  // Saving a new login after the form is sent.
  await signIn(page, 'bob', 'newpass1');
  check('the save banner shows after signing in', await surface(page));
  await shot(page, 'banner-save');
  await clickBannerSave(page);
  await next('changed', 15_000, 'entries');
  let { entries } = await bridgeSays('entries', 'entries');
  const bob = entries.find((e) => e.username === 'bob');
  check(
    'the new login is saved',
    bob?.password === 'newpass1' && bob.url === site,
    JSON.stringify(bob),
  );

  // A changed password updates the login.
  await signIn(page, 'alice', 'changed2');
  check('the update banner shows', await surface(page));
  await shot(page, 'banner-update');
  await clickBannerSave(page);
  await next('changed', 15_000, 'entries');
  ({ entries } = await bridgeSays('entries', 'entries'));
  check(
    'the password is updated',
    entries.find((e) => e.username === 'alice')?.password === 'changed2',
  );
  check('nothing else was added', entries.length === before + 1, String(entries.length));

  // The same login again: no banner.
  await signIn(page, 'alice', 'changed2');
  check('a saved login is not offered again', !(await surface(page, 2500)));

  // A login the page put in and sent itself is not checked at all.
  await page.goto(`${site}/login`);
  await Promise.all([
    page.waitForNavigation(),
    page.evaluate(() => {
      document.querySelector('#username').value = 'mallory';
      document.querySelector('#password').value = 'guess1';
      document.querySelector('form').requestSubmit();
    }),
  ]);
  check('a login the page sent itself gets no banner', !(await surface(page, 2500)));

  // Locked: the popup says so, the menu offers to unlock.
  await bridgeSays('lock', 'locked');
  await page.goto(`${site}/login`);
  await sleep(11_000); // past the background's 10-second cache of logins
  check('the popup says locked', (await popupText()).includes('locked'));
  await page.bringToFront();
  await page.click('#password');
  check('a locked vault shows the unlock item', await surface(page));
  await shot(page, 'menu-locked');
  // So does the email step of a two-step sign-in, not a newsletter's field.
  await page.goto(`${site}/newsletter`);
  await page.click('#email');
  check("a newsletter's email field gets no unlock item", !(await surface(page, 2500)));
  await page.goto(`${site}/email`);
  await page.click('#email');
  check('the email step of a two-step sign-in shows it', await surface(page));
  await shot(page, 'menu-locked-email-step');

  // Unlock, chosen there: the app is asked, and once the vault is open the
  // logins show on that field by themselves. Nothing is filled.
  await page.keyboard.press('ArrowDown');
  await sleep(SETTLE);
  await page.keyboard.press('Enter');
  await next('unlock');
  check('Unlock asks the app and closes the menu', !(await page.$(SURFACE)));
  await bridgeSays('unlock', 'unlocked');
  check('once unlocked, the logins show on that field', await surface(page));
  await shot(page, 'menu-after-unlock');
  check(
    'focus is on that field, and nothing is filled',
    await page.$eval('#email', (input) => document.activeElement === input && input.value === ''),
  );

  /** Whether the vault's entries changed within `ms`. */
  const nothingChanged = async (ms) => {
    const from = events.length;
    await sleep(ms);
    return !events.slice(from).some((e) => e.event === 'changed' && e.what === 'entries');
  };

  // Save on a locked vault: the app's unlock window opens, and once the
  // vault is open the login saves by itself.
  await bridgeSays('lock', 'locked');
  await signIn(page, 'carol', 'newpass3');
  check('a login typed on a locked vault gets the banner', await surface(page));
  await clickBannerSave(page);
  await next('unlock');
  check('Save on a locked vault asks the app to unlock it', await nothingChanged(1000));
  await shot(page, 'banner-waiting');
  await bridgeSays('unlock', 'unlocked');
  await next('changed', 15_000, 'entries');
  ({ entries } = await bridgeSays('entries', 'entries'));
  check(
    'once unlocked, it saves by itself',
    entries.find((e) => e.username === 'carol')?.password === 'newpass3',
  );
  await shot(page, 'banner-saved-after-unlock');

  // One that would change a saved login's password asks first.
  await bridgeSays('lock', 'locked');
  await signIn(page, 'alice', 'changed3');
  await surface(page);
  await clickBannerSave(page);
  await next('unlock');
  await bridgeSays('unlock', 'unlocked');
  check('a saved login is not changed by itself once unlocked', await nothingChanged(2500));
  await shot(page, 'banner-asks-update');
  await clickBannerSave(page);
  await next('changed', 15_000, 'entries');
  ({ entries } = await bridgeSays('entries', 'entries'));
  check(
    'Update, chosen then, changes it',
    entries.find((e) => e.username === 'alice')?.password === 'changed3',
  );

  // One saved already as typed: nothing to change, and it says so.
  await bridgeSays('lock', 'locked');
  await signIn(page, 'alice', 'changed3');
  await surface(page);
  await clickBannerSave(page);
  await next('unlock');
  await bridgeSays('unlock', 'unlocked');
  check('a login saved already changes nothing', await nothingChanged(2500));
  await shot(page, 'banner-already-saved');

  // "Couldn't sign in?" after a filled sign-in that came back. Remove on a
  // locked vault asks the app to unlock it, and is ready again once it's
  // open: it removes nothing by itself.
  await page.goto(`${site}/again`);
  await page.click('#password');
  await surface(page);
  await page.keyboard.press('ArrowDown');
  await sleep(SETTLE);
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.querySelector('#password').value !== '', {
    timeout: 15_000,
  });
  const tried = await page.$eval('#username', (input) => input.value);
  await Promise.all([page.waitForNavigation(), page.click('#submit')]);
  check('a filled sign-in that comes back asks "couldn’t sign in?"', await surface(page));
  await shot(page, 'signin-failed');
  await bridgeSays('lock', 'locked');
  // With the keyboard, from the page's last control: the banner's close
  // button, then Remove. Then from Keep login, which has focus, to Move.
  await page.focus('#submit');
  await sleep(SETTLE);
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab');
  await page.keyboard.press('Enter');
  await sleep(SETTLE);
  await page.keyboard.press('Tab');
  await page.keyboard.press('Enter');
  await next('unlock');
  check('Remove on a locked vault asks the app to unlock it', await nothingChanged(1000));
  await shot(page, 'signin-waiting');
  await bridgeSays('unlock', 'unlocked');
  check('once unlocked, it removes nothing by itself', await nothingChanged(2500));
  await shot(page, 'signin-ready');
  // (The bridge lists the recycle bin's entries too: the change is the sign.)
  await page.keyboard.press('Enter');
  check(
    'Move to recycle bin, chosen then, removes it',
    await next('changed', 15_000, 'entries').then(
      () => true,
      () => false,
    ),
    tried,
  );

  // The popup's Unlock opens the app's small unlock window, as the menu's does.
  await windowsLeft();
  await bridgeSays('lock', 'locked');
  const lockedPopup = await extensionPage('popup.html');
  await lockedPopup.waitForSelector('.btn.primary', { timeout: 15_000 });
  await shot(lockedPopup, 'popup-locked-unlock');
  await lockedPopup.click('.btn.primary');
  await next('unlock');
  check(
    "the popup's Unlock opens the app's unlock window",
    !events.some((e) => e.event === 'show' && !e.seen),
  );
  await lockedPopup.close().catch(() => undefined);
  await bridgeSays('unlock', 'unlocked');

  // The app forgot this browser (removed in its settings): the menu says so
  // and offers to connect again, which opens the connect page.
  await bridgeSays('forget', 'forgot');
  await page.bringToFront();
  await page.goto(`${site}/login`);
  await sleep(11_000); // past the background's 10-second cache of logins
  await page.click('#password');
  check('a browser the app disconnected gets "Connect again"', await surface(page));
  await shot(page, 'menu-disconnected');
  await page.keyboard.press('ArrowDown');
  await sleep(SETTLE);
  await page.keyboard.press('Enter');
  const reconnect = await opened('connect.html');
  check('Connect again opens the connect page', reconnect !== null);
  check(
    'the popup says this browser was disconnected',
    (await popupText()).includes('Browser disconnected'),
  );
  // Connected again there.
  if (reconnect) {
    await reconnect.waitForSelector('button.primary', { timeout: 15_000 });
    await reconnect.click('button.primary');
    await next('pairing');
    await reconnect.waitForSelector('h1.success', { timeout: 15_000 });
    await reconnect.close();
  }
  check('it connects again from there', (await popupText()).includes('Connected'));

  // Disconnecting from the popup removes the pairing in the app too.
  const popup = await extensionPage('popup.html');
  await popup.waitForSelector('button.danger', { timeout: 15_000 });
  await popup.click('button.danger');
  await popup.waitForFunction(
    () => document.querySelector('#app')?.textContent?.includes('Connect this browser'),
    { timeout: 15_000 },
  );
  await popup.close();
  const after = await bridgeSays('entries', 'entries');
  check('disconnecting removes the pairing in the app', after.browsers === 0);

  // The connect page on a locked vault: Unlock opens the app's unlock
  // window, and the page goes on by itself once the vault is open.
  await windowsLeft();
  await bridgeSays('lock', 'locked');
  const lockedConnect = await extensionPage('connect.html');
  await lockedConnect.waitForSelector('.problem', { timeout: 15_000 });
  await shot(lockedConnect, 'connect-locked');
  await lockedConnect.click('.actions .btn.primary');
  await next('unlock');
  await bridgeSays('unlock', 'unlocked');
  check(
    'the connect page goes on by itself once unlocked',
    await lockedConnect
      .waitForFunction(
        () =>
          !document.querySelector('.problem') && document.querySelector('.actions .btn.primary'),
        { timeout: 10_000 },
      )
      .then(
        () => true,
        () => false,
      ),
  );
  await shot(lockedConnect, 'connect-after-unlock');
  // Connected again, for what follows.
  await lockedConnect.click('.actions .btn.primary');
  await next('pairing');
  await lockedConnect.waitForSelector('h1.success', { timeout: 15_000 });
  await lockedConnect.close();

  // The app quits. A login field offers to open it; a sign-in typed by hand
  // meanwhile is let go, and a new password (a sign-up) is kept, its banner
  // offering to open the app and save. Neither is chosen here: that would
  // start the app installed on this machine.
  const gone = new Promise((resolve) => bridge.once('exit', resolve));
  bridge.stdin.end('quit\n');
  await gone;
  await page.bringToFront();
  await page.goto(`${site}/login`);
  await sleep(11_000); // past the background's 10-second cache of logins
  await page.click('#password');
  check('with the app not running, a login field offers to open it', await surface(page));
  await shot(page, 'menu-not-running');
  await signIn(page, 'dave', 'typed1');
  check('a sign-in typed while the app isn’t running gets no banner', !(await surface(page, 2500)));
  await page.goto(`${site}/signup`);
  // Focused by the page: no menu over the fields while typing.
  await page.focus('#email');
  await page.keyboard.type('erin@example.com');
  await page.focus('#new');
  await page.keyboard.type('chosen-4');
  await Promise.all([page.waitForNavigation(), page.keyboard.press('Enter')]);
  check(
    'a password set while the app isn’t running gets the banner, to open it and save',
    await surface(page),
  );
  await shot(page, 'banner-not-running');
} catch (error) {
  failures += 1;
  console.error(error);
} finally {
  await browser.close();
  if (!bridge.stdin.writableEnded) bridge.stdin.end('quit\n');
  server.close();
  // macOS makes Firefox's ~/Downloads in its home undeletable (an ACL).
  if (process.platform === 'darwin') spawnSync('chmod', ['-RN', profile]);
  await rm(profile, { recursive: true, force: true });
}

console.log(failures === 0 ? 'all checks passed' : `${failures} check(s) failed`);
process.exit(failures === 0 ? 0 : 1);
