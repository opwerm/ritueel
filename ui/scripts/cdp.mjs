// A tiny driver for headless Chrome over the DevTools protocol. No library.
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function launch() {
  const profile = await mkdtemp(join(tmpdir(), 'ritueel-chrome-'));
  const port = 9300 + Math.floor(Math.random() * 600);
  const chrome = spawn(
    process.env.CHROME ?? 'google-chrome',
    ['--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, '--no-first-run', '--no-sandbox', '--disable-gpu', '--hide-scrollbars', 'about:blank'],
    { stdio: 'ignore' },
  );
  let ended = null;
  chrome.on('error', (err) => { ended = `it could not be run: ${err.message}`; });
  chrome.on('exit', (code, signal) => { ended = signal ? `it was ended by the signal ${signal}` : `it exited with the code ${code}`; });
  async function json(path, method = 'GET') {
    // A cold start of Chrome on a busy runner takes longer than 12 seconds: wait up to 60.
    for (let i = 0; i < 300; i++) {
      if (ended) throw new Error(`chrome did not start: ${ended}`);
      try {
        return await (await fetch(`http://127.0.0.1:${port}${path}`, { method })).json();
      } catch {
        await sleep(200);
      }
    }
    chrome.kill();
    throw new Error('chrome did not start: no answer on its debugging port within 60 seconds');
  }
  const target = await json('/json/new?about:blank', 'PUT');
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  let id = 0;
  const pending = new Map();
  // What the page complained about: console errors, uncaught exceptions, and what the browser
  // logged as an error or a warning (a Content-Security-Policy violation is one of these).
  const problems = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
      return;
    }
    if (msg.method === 'Log.entryAdded' && ['error', 'warning'].includes(msg.params.entry.level)) {
      problems.push(`log ${msg.params.entry.level}: ${msg.params.entry.text}`);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      problems.push(`exception: ${msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text}`);
    } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') {
      problems.push(`console.error: ${msg.params.args.map((a) => a.value ?? a.description ?? '').join(' ')}`);
    }
  };
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const n = ++id;
      pending.set(n, (msg) => (msg.error ? reject(new Error(method + ': ' + msg.error.message)) : resolve(msg.result)));
      ws.send(JSON.stringify({ id: n, method, params }));
    });
  const evalJs = async (expression) => {
    const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error('eval failed: ' + (r.exceptionDetails.exception?.description ?? r.exceptionDetails.text));
    return r.result.value;
  };
  async function close() {
    try {
      ws.close();
    } catch {}
    chrome.kill();
    await sleep(300);
    await rm(profile, { recursive: true, force: true }).catch(() => {});
  }
  await send('Page.enable');
  await send('Log.enable');
  await send('Runtime.enable');
  return { send, evalJs, close, problems };
}

/**
 * The buttons of the rows of a page that do not start at the left edge of its heading: of each line of a row, the first one.
 * A walk looks at this on every page that it shows.
 */
export const astray = (evalJs) =>
  evalJs(`(() => {
    const heading = document.querySelector('main h1');
    if (!heading) return [];
    const left = heading.getBoundingClientRect().left;
    return [...document.querySelectorAll('main [data-row]')].flatMap((row) => {
      const all = [...row.children].map((e) => ({ words: e.textContent.trim(), box: e.getBoundingClientRect() })).filter((e) => e.box.width);
      const first = (e) => !all.some((o) => o.box.left < e.box.left && Math.abs(o.box.top - e.box.top) < 8);
      return all.filter((e) => first(e) && Math.abs(e.box.left - left) > 1).map((e) => e.words + ' at ' + Math.round(e.box.left) + ', the heading at ' + Math.round(left));
    });
  })()`);

/** Finds a button or link by its visible text (exact) and clicks it. Returns false when none is found. */
export const clickText = (evalJs, text) => {
  // The text goes into the script as character codes: numbers only, nothing to escape.
  const codes = [...String(text)].map((c) => c.codePointAt(0)).join(',');
  return evalJs(`(() => {
    const want = String.fromCodePoint(${codes});
    const els = [...document.querySelectorAll('button, a, [role=button], summary')].filter((e) => e.offsetParent !== null || e.getClientRects().length);
    const hit = els.find((e) => e.textContent.trim() === want) ?? els.find((e) => e.textContent.trim().startsWith(want));
    if (!hit) return false;
    hit.click();
    return true;
  })()`);
};
