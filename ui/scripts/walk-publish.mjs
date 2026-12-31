// Walks through the Publish page in "Try it" in headless Chrome: as a step of the first plan with every tick, every refused
// address and the yes, to the end of the plan; without sending; and on its own, with a server that is behind, one that gives no
// answer, one that refuses, GitHub by hand, and the page of a certificate root. After each press it looks where the focus is,
// and whether the bar with the yes is in the window and hides nothing of the open row. It fails like walk-changes.mjs: a wrong
// heading, a console error, a policy violation, a page that is wider than the window, a request to another host, or a stored
// value.
// usage: node scripts/walk-publish.mjs http://127.0.0.1:PORT/try/ [width height light|dark [folder for pictures]]
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { astray, launch, sleep } from './cdp.mjs';

const [base, width = '1280', height = '800', light = 'light', folder] = process.argv.slice(2);
if (!base) throw new Error('give the base URL');
if (folder) mkdirSync(folder, { recursive: true });
const { send, evalJs, close, problems } = await launch();
const failures = [];
const expect = (good, what) => {
  if (!good) failures.push(what);
  console.log(good ? 'PASS ' : 'FAIL ', what);
};

const q = (selector) => `document.querySelector(${JSON.stringify(selector)})`;
const heading = () => evalJs(`document.querySelector('main h1')?.textContent ?? ''`);
async function see(want) {
  const end = Date.now() + 20_000;
  for (;;) {
    const now = await heading();
    if (now === want) return;
    if (Date.now() > end) throw new Error(`expected the heading "${want}", saw "${now}"`);
    await sleep(50);
  }
}
/** The focus must be on something after a press, also when the button that was pressed is gone. */
async function keepsFocus(after) {
  const at = await evalJs(`(() => { const e = document.activeElement; return !e || e === document.body ? '' : e.tagName; })()`);
  if (!at) expect(false, `the focus is lost after "${after}" on "${await heading()}"`);
}
/** A press as a person does it: the focus goes to what is pressed. */
async function click(selector) {
  if (!(await evalJs(`(() => { const e = ${q(selector)}; if (!e) return false; e.focus(); e.click(); return true; })()`))) throw new Error(`nothing at ${selector} on "${await heading()}"`);
  await sleep(60);
  await keepsFocus(selector);
}
/** A button or a link that can be seen, by its words. */
async function press(words) {
  const found = await evalJs(
    `(() => { const same = (e) => e.textContent.trim() === ${JSON.stringify(words)}; const e = [...document.querySelectorAll('main button, main a, header button, header a')].find((x) => x.checkVisibility({ visibilityProperty: true }) && (same(x) || [...x.querySelectorAll('b, .text-big')].some(same))); if (!e) return false; e.focus(); e.click(); return true; })()`,
  );
  if (!found) throw new Error(`no "${words}" on "${await heading()}"`);
  await sleep(80);
  await keepsFocus(words);
}
async function type(selector, text) {
  await evalJs(`(() => { const e = ${q(selector)}; e.focus(); e.select(); })()`);
  if (text) await send('Input.insertText', { text });
  else await evalJs(`(() => { const e = ${q(selector)}; Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, ''); e.dispatchEvent(new Event('input', { bubbles: true })); })()`);
}
const select = (selector, value) =>
  evalJs(`(() => { const s = ${q(selector)}; Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(s, ${JSON.stringify(value)}); s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
async function jump(id) {
  await evalJs(`location.hash = '#/keys'`);
  await select('.bar select', id);
  await sleep(100);
}
/** `whole`: the whole page. Else what a person sees in the window. */
const shot = async (name, whole = false) => {
  await sleep(450);
  const wide = await evalJs('document.documentElement.scrollWidth - document.documentElement.clientWidth');
  if (wide > 0) expect(false, `${name}: ${wide} px wider than the window`);
  for (const button of await astray(evalJs)) expect(false, `${name}: ${button}`);
  if (!folder) return;
  const metrics = (h) => send('Emulation.setDeviceMetricsOverride', { width: +width, height: h, deviceScaleFactor: 1, mobile: +width < 600 });
  const tall = whole ? Math.max(+height, await evalJs('document.documentElement.scrollHeight')) : +height;
  if (tall > +height) await metrics(tall);
  const { data } = await send('Page.captureScreenshot', { format: 'png' });
  if (tall > +height) await metrics(+height);
  writeFileSync(join(folder, `${name}.png`), Buffer.from(data, 'base64'));
};
/** The words that can be seen: a closed row is in the page too, but hidden. */
const words = async () => (await evalJs('document.querySelector("main").innerText')).replace(/\s+/g, ' ');
const has = async (some, what) => expect((await words()).includes(some), what);
const hasNot = async (some, what) => expect(!(await words()).includes(some), what);
const focused = (selector) => evalJs(`document.activeElement === ${q(selector)}`);

/** The yes stands at the end of the list: nothing of the page sticks to the window. */
async function noBar(when) {
  const stuck = await evalJs(`[...document.querySelectorAll('main div')].some((d) => getComputedStyle(d).position === 'sticky')`);
  expect(!stuck, `nothing of the page sticks to the window: ${when}`);
}
const strip = () => evalJs(`Math.round(document.querySelector('.bar')?.getBoundingClientRect().top ?? innerHeight)`);
/** Opens a row, and waits until it is open to its full height. */
async function open(row) {
  if (!(await evalJs(`!!document.getElementById(${JSON.stringify(`row-${row}`)})`))) throw new Error(`no row ${row}`);
  if ((await evalJs(`document.getElementById(${JSON.stringify(`row-${row}`)}).getAttribute('aria-expanded')`)) !== 'true') await click(`#row-${row}`);
  await sleep(450);
}
/** All of the open row is above the strip, or it is taller than the room and begins at the top. */
async function rowSeen(row) {
  const [top, bottom] = await evalJs(`(() => { const r = document.getElementById(${JSON.stringify(`row-${row}`)}).closest('.grid').getBoundingClientRect(); return [Math.round(r.top), Math.round(r.bottom)]; })()`);
  const foot = await strip();
  expect(top >= 0 && (bottom <= foot + 1 || top <= 24), `the open row "${row}" is in the window (row ${top} to ${bottom}, strip at ${foot})`);
}
const tick = (server) => click(`main input[aria-label="Send to ${server}"]`);
const yes = () => click('main input[name=yes]');

/** The step of the first plan, with everything on it, to the end of the plan. */
async function plan() {
  await jump('publish');
  await see('Publish your new keys?');
  await has('This is the only step that you cannot take back.', 'the page says that a send cannot be taken back');
  await has('nothing is sent, saved or copied', 'the page itself says that nothing is sent in "Try it"');
  await has('Yes: send my new keys to keys.openpgp.org and keyserver.ubuntu.com.', 'the yes names every server');
  await noBar('at the start');
  await shot('01-step');
  await shot('01-step-whole', true);
  await press('Publish');
  await has('Tick the box to say yes.', 'without the tick nothing is sent');
  expect(await focused('main input[name=yes]'), 'the focus is on the box of the yes');
  await noBar('with an error');
  await shot('02-no-yes');

  await open('key');
  await rowSeen('key');
  await shot('03-public-key');
  await press('Copy the fingerprint');
  await has('Paste it where somebody asks for your fingerprint.', 'a copy says that it was made');
  await press('Save the public key file');
  await has('public-key.asc, in your folder Documents.', 'the saved file says its name and place');

  await yes();
  await tick('keyserver.ubuntu.com');
  await has('Yes: send my new keys to keys.openpgp.org.', 'the yes names the servers with a tick only');
  expect(!(await evalJs(`${q('main input[name=yes]')}.checked`)), 'another list of servers is another question: the box is empty again');
  await has('Left out: keyserver.ubuntu.com.', 'the page says which server is left out');
  await tick('keys.openpgp.org');
  await has('No key server has a tick. Nothing is sent.', 'without a tick nothing is sent');
  await hasNot('Yes: send', 'without a tick there is no yes');
  await noBar('without a tick');
  await shot('04-no-tick');
  await tick('keys.openpgp.org');
  await tick('keyserver.ubuntu.com');
  await open('server-0');
  await rowSeen('server-0');
  await has('keys.openpgp.org has no copy of your key.', 'a server says what it has');
  await shot('05-server');

  await open('add');
  await rowSeen('add');
  for (const [address, why] of [
    ['', 'Type the address of a key server, like keys.example.org.'],
    ['two words', 'Type the address of a key server, like keys.example.org.'],
    ['https://keys.openpgp.org/', 'This server is on your list already.'],
    ['down.example.org', 'ritueel got no answer from down.example.org. It is not added.'],
    ['www.example.org', 'www.example.org answered, but it is not a key server. It is not added.'],
  ]) {
    await type('#server', address);
    await press('Add');
    await has(why, `"${address}" is not added, and the page says why`);
    expect(await focused('#server'), 'the focus is in the field');
  }
  await rowSeen('add');
  await shot('06-not-added');
  await type('#server', 'keys.example.org');
  await press('Add');
  await sleep(450);
  expect(await focused('#row-server-2'), 'the focus goes to the row of the new server');
  await rowSeen('server-2');
  await has('keys.openpgp.org, keyserver.ubuntu.com and keys.example.org', 'the yes names the new server too');
  await shot('07-added');
  await press('Take off the list');
  await has('Keys that were sent stay on keys.example.org: nobody can take them back.', 'taking a server off says what stays');
  await press('Keep it');
  await press('Take off the list');
  await press('Take it off');
  await sleep(450);
  await hasNot('keys.example.org', 'the server is off the list, and out of the yes');
  await keepsFocus('Take it off');
  await open('add');
  await type('#server', 'pgp.example.org');
  await press('Add');
  await sleep(450);

  await yes();
  await shot('08-yes');
  await press('Publish');
  // one server refused, so the heading does not say "published"
  await see('2 of 3 servers have it.');
  expect(await focused('main h1'), 'after the send the focus is on the heading');
  await has('ritueel sent it to keys.openpgp.org and keyserver.ubuntu.com, and read it back from each.', 'the page names the servers that took it');
  await has('pgp.example.org did not take it.', 'the page names the server that refused');
  await sleep(450);
  expect((await evalJs(`document.getElementById('row-key').getAttribute('aria-expanded')`)) === 'true', 'the public key is open, to save or copy it');
  expect((await evalJs('scrollY')) < 2, 'the page stays at its heading');
  await noBar('after the send');
  await shot('09-sent');
  await shot('09-sent-whole', true);
  await open('server-2');
  await rowSeen('server-2');
  await has('It said: “too many requests, try later”.', 'a refusal has the words of the server');
  await shot('10-refused');
  await press('Take off the list');
  await press('Take it off');
  await open('server-0');
  await has('only after you click the link in that mail', 'a server that mails says what to do');
  await shot('11-mail');
  await press('I clicked the link. Look again');
  await has('ritueel read your key back from keys.openpgp.org', 'after the click the server is up to date');
  await gitHub();
  await press('Go on');
  await see('Use day-a on this computer.');
  await press('Done');
  await see('Put the root cards away.');
  await shot('20-away');
  await evalJs(`document.querySelectorAll('main input[type=checkbox]').forEach((e) => e.click())`);
  await sleep(60);
  await press('Finish');
  await see('Three things are left.');
  await shot('21-left');
  await click('main h1');
  await evalJs(`[...document.querySelectorAll('main button')].find((e) => e.textContent.trim() === 'Save a calendar file').click()`);
  await see('Two things are left.');
  await has('Saved: ritueel-dates.ics', 'the calendar file is saved');
  await press('Open Publish');
  await see('Your public key is published.');
  await has('Your old GPG key may be on servers', 'a person with an old key is offered a search for older copies');
  await press('Back to your keys');
  await see('One thing is left.');
  await press('Choose the day');
  await see('On which day should your old GPG key end?');
  await type('#end-day', '28');
  await select('#end-month', '2');
  await select('#end-year', '2027');
  await press('Save the day');
  await see('Your keys are made.');
  await shot('22-made');
}

/** GitHub by hand, on the page of the step: the GPG key, then the login key. */
async function gitHub() {
  await open('github');
  await rowSeen('github');
  await has('ritueel never signs in to GitHub.', 'GitHub is done by hand');
  expect((await evalJs(`[...document.querySelectorAll('main a[href^="https://github.com/"]')].length`)) > 0, 'there is a link to GitHub');
  await shot('12-github');
  await press('Copy the public key');
  await has('Copied.', 'the copy is said in the step');
  await type('#github-name-gpg', 'not a name');
  await press('Save the name');
  await has('Type your name on GitHub, like example-person.', 'a wrong name is refused');
  expect(await focused('#github-name-gpg'), 'the focus is on the name');
  await type('#github-name-gpg', 'example-person');
  await press('Save the name');
  await has('Your public key is not in the public list of example-person.', 'with the name ritueel looks at the public list');
  await press('I did it. Look again');
  await has('GitHub has your newest public key.', 'the second look finds the key');
  await shot('13-github-done');
  await open('github-login');
  await rowSeen('github-login');
  await press('I did it. Look again');
  await has('GitHub has your newest login key.', 'the login key has its own row');
}

/** No tick, so nothing is sent, and the first page says so. */
async function without() {
  await jump('publish');
  await see('Publish your new keys?');
  await tick('keys.openpgp.org');
  await tick('keyserver.ubuntu.com');
  await press('Go on without sending');
  await see('Use day-a on this computer.');
  await press('Done');
  await see('Put the root cards away.');
  await evalJs(`document.querySelectorAll('main input[type=checkbox]').forEach((e) => e.click())`);
  await sleep(60);
  await press('Finish');
  await see('Three things are left.');
  await has('Your public key is on no key server.', 'the first page says that nobody can find the key');
  await shot('30-nowhere');
  await press('Open Publish');
  await see('Publish your public key?');
  await has('Yes: send my public key to', 'the page asks again, with every tick back');
  await shot('31-later');
}

/** A server and GitHub are behind. */
async function behind() {
  await jump('publish-behind');
  await see('One thing is left.');
  await shot('40-behind-left');
  await press('Open Publish');
  await see('Publish what changed?');
  await open('server-1');
  await has('New here: the keys of day-a', 'the row says what the server misses');
  await rowSeen('server-1');
  await shot('41-behind');
  await yes();
  await press('Publish');
  await see('Your public key is published.');
  await sleep(100);
  expect(await focused('main h1'), 'after the send the focus is on the heading');
  expect((await evalJs('scrollY')) < 2, 'and the page is at its top');
  await has('ritueel sent it to keyserver.ubuntu.com, and read it back from it.', 'the page says what was sent');
  await open('github-login');
  await has('New here: the login key of day-a', 'GitHub says what it misses');
  await rowSeen('github-login');
  await shot('42-github-old');
  await press('Look again');
  await has('ritueel looked again on', 'one more look is said');
}

/** A server gives no answer, and one refuses. */
async function trouble() {
  await jump('publish-trouble');
  await press('Open Publish');
  await see('Publish your public key?');
  await open('server-2');
  await rowSeen('server-2');
  await has('ritueel does not know whether your key is there', 'no answer is never "not there"');
  expect(!(await evalJs(`!!${q('main input[aria-label="Send to keys.example.net"]')}`)), 'a server without an answer has no tick');
  await shot('50-silent');
  await press('Ask again');
  await has('keys.example.net has no copy of your key.', 'the second question has an answer');
  await tick('keys.example.net');
  await yes();
  await press('Publish');
  await has('pgp.example.org did not take it.', 'the page says who refused');
  await hasNot('read it back', 'nothing was read back, and the page does not say so');
  await noBar('after a refusal');
  await open('server-3');
  await shot('51-refused');
  await tick('pgp.example.org');
  await yes();
  await press('Publish');
  await has('ritueel sent it to pgp.example.org, and read it back from it.', 'the second send is taken');
}

/** The ways to the page, and the page of a certificate root. */
async function ways() {
  await jump('owners');
  await press('Files and settings');
  await see('Files and settings.');
  await press('Open Publish');
  await sleep(100);
  await has('Others find your public key on these key servers and on GitHub.', '"Files and settings" leads to the Publish page');
  await open('add');
  await has('One list for this computer, for every owner.', 'the server list belongs to the computer');
  await press('Back to files and settings');
  await see('Files and settings.');
  await evalJs(`location.hash = '#/key/me/main'`);
  await see('Your main key.');
  await press('Publish');
  await sleep(100);
  await press('Back to the key');
  await see('Your main key.');
  await evalJs(`location.hash = '#/publish/lab/root-main'`);
  await see('A certificate root is not published.');
  await has('every machine that must trust your root', 'a certificate root says who needs its file');
  await shot('60-root');
  await jump('brought');
  await evalJs(`location.hash = '#/publish/me/main'`);
  await sleep(150);
  await open('older');
  await has('Each of them sees which key is looked for', 'the servers are named before they are asked');
  await hasNot('Already ended', 'nothing is asked by itself');
  await shot('61-older');
  await press('Look now');
  await sleep(200);
  await has('Already ended', 'the keys that were found are sorted');
  await has('Did you make this key?', 'a key that the own copy lacks is asked about');
  await hasNot('The plan', 'no plan without an answer');
  await shot('62-found', true);
  await click('main input[name^="say-"][value="lost"]');
  await has('Change my public key', 'the answers make a plan that can be started');
  await shot('63-plan', true);
  await click('main a[href="#/found/me/main"]');
  await sleep(200);
  await has('A key that ends stays in it, marked as ended.', 'the plan says what a key that ends is');
  await has('Have ready:', 'and what to have ready');
  await shot('64-change', true);
  await evalJs(`location.hash = '#/publish/me/main'`);
  await sleep(150);
  // the page asks anew after it was left, so the servers are asked again
  await open('older');
  await press('Look now');
  await sleep(200);
  await click('main input[name^="made-"][value="no"]');
  await has('Somebody else can use your main key.', 'a key that is not yours leads to a stolen main key');
  await shot('63-plan', true);
}

try {
  await send('Emulation.setDeviceMetricsOverride', { width: +width, height: +height, deviceScaleFactor: 1, mobile: +width < 600 });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('ritueel-mode', ${JSON.stringify(light)})` });
  await send('Page.navigate', { url: base });
  await see('What do you want to make?');
  for (const part of [plan, without, behind, trouble, ways]) {
    try {
      await part();
      expect(true, part.name);
    } catch (e) {
      await shot(`failed-${part.name}`);
      expect(false, `${part.name}: ${e.message}`);
    }
  }
  const seen = JSON.parse(await evalJs('JSON.stringify(performance.getEntriesByType("resource").map((r) => r.name))'));
  expect(seen.length > 0 && seen.every((url) => url.startsWith(base)), `all ${seen.length} requests go to the server of the page`);
  expect((await evalJs('JSON.stringify([Object.keys(localStorage), sessionStorage.length, document.cookie])')) === '[["ritueel-mode"],0,""]', 'nothing is stored but light or dark');
} catch (e) {
  expect(false, e.message);
}
for (const problem of problems) expect(false, problem);
await close();
console.log(failures.length ? `${failures.length} FAILED` : 'ALL PASS', width, height, light);
process.exitCode = failures.length ? 1 : 0;
