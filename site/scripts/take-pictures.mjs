#!/usr/bin/env node
// Pictures of a few pages of the built site, for a person to look at before a change of the layout or
// the menu. Every page is photographed in the light and in the dark theme, at 1440x900 and at 390x844
// (a phone), as one PNG of the whole page (the capture reaches beyond the window). The files are named
// <page>-<theme>-<width>.png: <page> is the path with each "/" turned into "_", the first and the last
// "_" dropped, and "home" for "/", so "/pki/" in the light theme at 1440 px is pki-light-1440.png and
// "/learn/what-is-a-root/" at 390 px in the dark theme is learn_what-is-a-root-dark-390.png.
//
// The pages are served from the build folder by a small local server, the way check-fit.mjs and
// check-render.mjs do it. Requests to /api/* have no Worker behind them here and are answered 503, as
// check-render.mjs does for its "down" case: the status page shows its snapshot and says so. The theme
// is the emulated colour scheme of a fresh browser profile, with no stored choice (as in check-fit.mjs);
// animations are set to reduced motion so a picture does not catch one half-way.
//
// Default pages: /, /pki/, /guides/openpgp-sign-git/, /learn/what-is-a-root/, /how-it-works/,
// /glossary/, /design/, /status/. --page <path> (may repeat) replaces the list. The run fails (exit 1) when a page is not
// in the build, when Chrome is not found, and when it saved no picture; a wrong command line exits 2, and
// so do two pages that would get the same file name (checked before any picture is taken). The module
// can be imported (DEFAULT_PAGES, nameOf, fileOf, main); the run starts only when it is the entry point.
// It prints one line per picture and a last line with the count.
//
// Needs Chrome or Chromium (CHROME, or google-chrome / chromium on PATH) and Node 22+ (global fetch
// and WebSocket). No npm dependency.
//
// usage: site/scripts/take-pictures.mjs <dist> <out-dir> [--page <path>]...        (needs `just site-build`)
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, normalize, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const USAGE = 'usage: site/scripts/take-pictures.mjs <dist> <out-dir> [--page <path>]...';
export const DEFAULT_PAGES = ['/', '/pki/', '/guides/openpgp-sign-git/', '/learn/what-is-a-root/', '/how-it-works/', '/glossary/', '/design/', '/status/'];
const THEMES = ['light', 'dark'];
const SIZES = [{ width: 1440, height: 900, mobile: false }, { width: 390, height: 844, mobile: true }];
const MAX_HEIGHT = 16000; // Chrome cannot make a texture taller than 16384 px
const LAUNCH_MS = 120_000;
const COMMAND_MS = 60_000;
const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.xml': 'application/xml', '.txt': 'text/plain', '.webmanifest': 'application/manifest+json',
  '.woff2': 'font/woff2', '.woff': 'font/woff', '.png': 'image/png', '.jpg': 'image/jpeg', '.webp': 'image/webp', '.ico': 'image/x-icon', '.wasm': 'application/wasm',
};

// A wrong command line: throws an Error that main() answers with exit code 2.
function parseArgs(argv) {
  const folders = [];
  const given = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--page') {
      const value = argv[++i];
      if (value === undefined || !value.startsWith('/')) throw new Error('--page needs a path that starts with "/"');
      given.push(value);
    } else if (argv[i].startsWith('--')) throw new Error(`unknown option ${argv[i]}`);
    else folders.push(argv[i]);
  }
  if (folders.length !== 2) throw new Error('give the build folder and the folder for the pictures');
  return { dist: resolve(folders[0]), outDir: resolve(folders[1]), pages: given.length > 0 ? given : DEFAULT_PAGES };
}

function findChrome() {
  for (const c of [process.env.CHROME, 'google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser'].filter(Boolean)) {
    if (spawnSync(c, ['--version'], { encoding: 'utf8', timeout: 60000 }).status === 0) return c;
  }
  throw new Error('no Chrome or Chromium found: set CHROME, or put google-chrome or chromium on PATH');
}

// The file the server sends for a path: the file itself, or index.html of a folder. null when there is none.
function distFileOf(dist, path) {
  let file;
  try { file = join(dist, normalize(decodeURIComponent(path))); } catch { return null; }
  if (file !== dist && !file.startsWith(dist + sep)) return null;
  if (existsSync(file) && statSync(file).isDirectory()) file = join(file, 'index.html');
  return existsSync(file) && statSync(file).isFile() ? file : null;
}

function serve(dist) {
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    // No Worker stands behind the site here: the live data of the status page is "not available".
    if (path.startsWith('/api/')) { res.writeHead(503, { 'content-type': 'text/plain; charset=utf-8' }).end('not available'); return; }
    const file = distFileOf(dist, path);
    if (file === null) { res.writeHead(404).end('not found'); return; }
    res.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream' }).end(readFileSync(file));
  });
  return new Promise((ok) => server.listen(0, '127.0.0.1', () => ok(server)));
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function launchOnce(chrome) {
  const profile = mkdtempSync(join(tmpdir(), 'take-pictures-'));
  const child = spawn(chrome, ['--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage', '--hide-scrollbars',
    '--no-first-run', '--no-default-browser-check', '--disable-background-networking', '--disable-extensions',
    '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  let err = '';
  return new Promise((ok, fail) => {
    const bad = (why) => {
      child.kill('SIGKILL');
      rmSync(profile, { recursive: true, force: true });
      fail(new Error(`${why}\n--- Chrome stderr ---\n${err.slice(-4000) || '(empty)'}\n---`));
    };
    const timer = setTimeout(() => bad(`Chrome did not print its DevTools address within ${LAUNCH_MS / 1000} s`), LAUNCH_MS);
    child.stderr.on('data', (d) => {
      err += d;
      const m = err.match(/DevTools listening on ws:\/\/[^:/\s]+:(\d+)\//);
      if (m) { clearTimeout(timer); child.stderr.removeAllListeners('data'); child.stderr.resume(); ok({ child, port: m[1], profile }); }
    });
    child.on('error', (e) => { clearTimeout(timer); bad(`could not start ${chrome}: ${e.message}`); });
    child.on('exit', (code, sig) => { if (!err.includes('DevTools listening')) { clearTimeout(timer); bad(`Chrome exited early (code ${code}, signal ${sig})`); } });
  });
}
// One retry of the launch: a browser that never came up says nothing about the page.
async function launch(chrome) {
  try { return await launchOnce(chrome); } catch (e) { console.error(`take-pictures: Chrome launch failed, retrying once: ${e.message}`); return await launchOnce(chrome); }
}

// A minimal CDP client over the page's WebSocket. A command that gets no answer fails after COMMAND_MS.
function connect(url) {
  const ws = new WebSocket(url);
  let id = 0;
  const pending = new Map();
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) {
      const { ok, fail } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? fail(new Error(msg.error.message)) : ok(msg.result);
    }
  };
  const opened = new Promise((ok, fail) => { ws.onopen = ok; ws.onerror = () => fail(new Error('CDP socket failed')); });
  return opened.then(() => ({
    send: (method, params = {}) => new Promise((ok, fail) => {
      const n = ++id;
      const timer = setTimeout(() => { pending.delete(n); fail(new Error(`no answer to ${method} within ${COMMAND_MS / 1000} s`)); }, COMMAND_MS);
      pending.set(n, { ok: (r) => { clearTimeout(timer); ok(r); }, fail: (e) => { clearTimeout(timer); fail(e); } });
      ws.send(JSON.stringify({ id: n, method, params }));
    }),
    close: () => ws.close(),
  }));
}

// Wait for the page to be loaded and its fonts ready; on the status page also for the note that says the
// live data is not available (its script shows it after the 503), but not for more than 5 s.
const SETTLE = `(async () => {
  if (document.readyState !== 'complete') await new Promise((r) => addEventListener('load', r, { once: true }));
  await document.fonts.ready;
  const note = document.querySelector('[data-live-note]');
  const end = Date.now() + 5000;
  while (note && note.hidden && Date.now() < end) await new Promise((r) => setTimeout(r, 100));
  return document.readyState;
})()`;

// "/" is home; "/learn/what-is-a-root/" is learn_what-is-a-root. Any other odd character becomes "_" too.
export const nameOf = (pagePath) => (pagePath === '/' ? 'home' : pagePath.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^_+|_+$/g, '') || 'page');

// The whole file name of a picture: "pki-light-1440.png".
export const fileOf = (pagePath, theme, width) => `${nameOf(pagePath)}-${theme}-${width}.png`;

async function shoot(cdp, base, outDir, path, theme, size) {
  await cdp.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: theme }, { name: 'prefers-reduced-motion', value: 'reduce' }] });
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: size.width, height: size.height, deviceScaleFactor: 1, mobile: size.mobile });
  await cdp.send('Page.navigate', { url: 'about:blank' });
  const nav = await cdp.send('Page.navigate', { url: `${base}${path}` });
  if (nav.errorText) throw new Error(`could not load ${path}: ${nav.errorText}`);
  await sleep(500);
  const settled = await cdp.send('Runtime.evaluate', { expression: SETTLE, returnByValue: true, awaitPromise: true });
  if (settled.exceptionDetails) throw new Error(`the page ${path} did not settle: ${JSON.stringify(settled.exceptionDetails)}`);
  await sleep(300);
  const metrics = await cdp.send('Page.getLayoutMetrics');
  const content = metrics.cssContentSize ?? metrics.contentSize;
  const width = Math.max(size.width, Math.ceil(content.width));
  const fullHeight = Math.max(size.height, Math.ceil(content.height));
  const height = Math.min(fullHeight, MAX_HEIGHT);
  const shot = await cdp.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true, clip: { x: 0, y: 0, width, height, scale: 1 } });
  const png = Buffer.from(shot.data ?? '', 'base64');
  if (png.length === 0) throw new Error(`Chrome returned an empty picture of ${path}`);
  const file = join(outDir, fileOf(path, theme, size.width));
  writeFileSync(file, png);
  return { file, bytes: png.length, width, height, cut: fullHeight > height };
}

// The command line. Returns the exit code: 0 all pictures saved, 1 a failure, 2 a wrong command line
// (or two pages that would get one file name).
export async function main(argv) {
  let parsed;
  try {
    parsed = parseArgs(argv);
    const seen = new Map();
    for (const path of parsed.pages) {
      const name = nameOf(path);
      if (seen.has(name)) throw new Error(`the pages ${seen.get(name)} and ${path} would get the same file name (${name}-<theme>-<width>.png)`);
      seen.set(name, path);
    }
  } catch (e) {
    console.error(`take-pictures: ${e.message}\n${USAGE}`);
    return 2;
  }
  const { dist, outDir, pages } = parsed;
  let saved = 0;
  let code = 0;
  let server;
  let chrome;
  try {
    if (!existsSync(dist) || !statSync(dist).isDirectory()) throw new Error(`${dist} is not a folder; build the site first`);
    for (const path of pages) {
      if (distFileOf(dist, path) === null) throw new Error(`${path} is not in ${dist}; build the site first`);
    }
    const chromeCommand = findChrome();
    mkdirSync(outDir, { recursive: true });
    server = await serve(dist);
    const base = `http://127.0.0.1:${server.address().port}`;
    chrome = await launch(chromeCommand);
    const target = await (await fetch(`http://127.0.0.1:${chrome.port}/json/new?about:blank`, { method: 'PUT' })).json();
    const cdp = await connect(target.webSocketDebuggerUrl);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    for (const path of pages) {
      for (const theme of THEMES) {
        for (const size of SIZES) {
          const r = await shoot(cdp, base, outDir, path, theme, size);
          saved++;
          console.log(`take-pictures: ${path} ${theme} ${size.width}x${size.height} -> ${r.file} (${r.width}x${r.height}, ${r.bytes} bytes${r.cut ? `, cut at ${MAX_HEIGHT} px` : ''})`);
        }
      }
    }
    cdp.close();
  } catch (e) {
    console.error(`take-pictures: FAIL ${e.message}`);
    code = 1;
  } finally {
    chrome?.child.kill('SIGKILL');
    server?.close();
    await sleep(200);
    if (chrome) rmSync(chrome.profile, { recursive: true, force: true });
  }
  if (saved === 0) code = 1;
  if (code === 0) console.log(`take-pictures: ${saved} pictures in ${outDir}`);
  else console.error(`take-pictures: FAIL ${saved} of ${pages.length * THEMES.length * SIZES.length} pictures saved`);
  return code;
}

function isEntryPoint() {
  try {
    return process.argv[1] !== undefined && pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isEntryPoint()) process.exit(await main(process.argv.slice(2)));
