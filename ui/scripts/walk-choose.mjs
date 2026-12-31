// Walks through the page that chooses a folder or a file, in "Try it" in headless Chrome: the places, one folder at a time,
// strange and very long names, a folder that may not be opened, too many names, an empty one, a file that is chosen, a stick
// that is pulled out, a file that is dropped, and the keyboard alone. It fails like try-walk.mjs: a wrong heading, a console
// error, a policy violation, a page that is wider than the window, a request to another host, or a stored value.
// usage: node scripts/walk-choose.mjs http://127.0.0.1:PORT/try/ [width height light|dark [folder for pictures]]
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
/** A button or a link by its words. A row or a tile is found by its title. */
const button = (words) => `[...document.querySelectorAll('main button, main a, .bar button')].find((x) => [x, ...x.querySelectorAll('b, .text-big')].some((e) => e.textContent.trim() === ${JSON.stringify(words)}) || x.getAttribute('aria-label') === ${JSON.stringify(words)})`;
async function press(words) {
  if (!(await evalJs(`(() => { const e = ${button(words)}; if (!e) return false; e.click(); return true; })()`))) throw new Error(`no "${words}" on "${await heading()}"`);
  await sleep(60);
}
async function key(name, code, text) {
  await send('Input.dispatchKeyEvent', { type: 'keyDown', key: name, code: name, windowsVirtualKeyCode: code, ...(text ? { text } : {}) });
  await send('Input.dispatchKeyEvent', { type: 'keyUp', key: name, code: name, windowsVirtualKeyCode: code });
  await sleep(60);
}
/** With the keyboard alone: Tab to the button with these words, and Enter. */
async function keys(words) {
  for (let i = 0; i < 60; i++) {
    await key('Tab', 9);
    if (await evalJs(`document.activeElement === ${button(words)}`)) return key('Enter', 13, '\r');
  }
  throw new Error(`Tab does not reach "${words}" on "${await heading()}"`);
}
const text = async () => (await evalJs('document.querySelector("main").innerText')).replace(/\s+/g, ' ');
const has = async (words, what) => expect((await text()).includes(words), what);
const shot = async (name) => {
  await sleep(450);
  const wide = await evalJs('document.documentElement.scrollWidth - document.documentElement.clientWidth');
  if (wide > 0) expect(false, `${name}: ${wide} px wider than the window`);
  for (const button of await astray(evalJs)) expect(false, `${name}: ${button}`);
  if (!folder) return;
  const { data } = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(folder, `${name}.png`), Buffer.from(data, 'base64'));
};
const disabled = (words) => evalJs(`${button(words)}?.disabled ?? null`);

const WHOLE = 'Choose the folder of your keys.';
const FILE = 'Choose the request file.';
try {
  await send('Emulation.setDeviceMetricsOverride', { width: +width, height: +height, deviceScaleFactor: 1, mobile: +width < 600 });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('ritueel-mode', ${JSON.stringify(light)})` });
  await send('Page.navigate', { url: base });
  await see('What do you want to make?');
  const jump = async (id) => {
    await evalJs(`(() => { location.hash = '#/keys'; const s = document.querySelector('.bar select'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(s, ${JSON.stringify(id)}); s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
    await sleep(120);
  };

  // A file is wanted.
  await jump('sign-open');
  await see('Open the request of the service.');
  await press('Choose the request file');
  await see(FILE);
  expect((await evalJs(`[...document.querySelectorAll('ul[aria-label="Places"] li')].map((e) => e.textContent).join()`)).startsWith('SAFE-1USB stick,SAFE-2USB stick,'), 'the sticks come first, by their names');
  expect(await evalJs(`document.activeElement === document.querySelector('main h1')`), 'the heading has the focus');
  await shot('1-places');
  await press('SAFE-1USB stick');
  await has('old-key.asc', 'a folder shows its files');
  expect((await disabled('Use this file')) === true, 'nothing is used before a file is chosen');
  await shot('2-folder');
  await press('old-key.ascfile');
  await has('Chosen: old-key.asc', 'the chosen file is named');
  expect((await disabled('Use this file')) === false, 'a chosen file can be used');
  await shot('3-file-chosen');
  // A file that is dropped here does not replace the page.
  expect(await evalJs(`(() => { const e = new DragEvent('drop', { bubbles: true, cancelable: true }); return !document.querySelector('main').dispatchEvent(e); })()`), 'a drop does nothing');
  await press('Pull out the USB stick, or plug it in');
  await has('That is not there any more.', 'a stick that was pulled out is said');
  await shot('4-stick-gone');
  await press('Pull out the USB stick, or plug it in');
  await press('Back');
  await see('Open the request of the service.');

  // A folder is wanted, with the keyboard alone.
  await jump('owners');
  await press('Files and settings');
  await see('Files and settings.');
  await press('Use my keys on another computer');
  await see('Use my keys on another computer.');
  await keys('Choose a folder');
  await see(WHOLE);
  await keys('SAFE-2USB stick');
  await has('<b>notes</b>', 'a name with markup is shown as text');
  await has('2 names are not shown', 'what is not shown is said');
  await shot('5-strange-names');
  await keys('Places');
  await keys('DocumentsFolder');
  await keys('privatefolder');
  await has('That folder may not be opened.', 'a closed folder is said');
  await keys('scansfolder');
  await has('This folder has too many names', 'too many names are said');
  expect((await disabled('Use this folder')) === false, 'a folder with files can be used');
  await keys('Back to Documents');
  await keys('keysfolder');
  await has('This folder is empty. You can use it.', 'an empty folder is said');
  await shot('6-empty');
  await keys('Use this folder');
  await see('Use my keys on another computer.');
  await has('Folder Documents/keys', 'the folder that was chosen is the one that is shown');

  const seen = JSON.parse(await evalJs('JSON.stringify(performance.getEntriesByType("resource").map((r) => r.name))'));
  expect(seen.length > 0 && seen.every((url) => url.startsWith(base)), `all ${seen.length} requests go to the server of the page`);
  expect((await evalJs('JSON.stringify([Object.keys(localStorage), sessionStorage.length, document.cookie])')) === '[["ritueel-mode"],0,""]', 'nothing is stored but light or dark');
} catch (error) {
  expect(false, error.message);
}
for (const problem of problems) expect(false, problem);
await close();
console.log(failures.length ? `${failures.length} FAILED` : 'ALL PASS', width, height, light);
process.exitCode = failures.length ? 1 : 0;
