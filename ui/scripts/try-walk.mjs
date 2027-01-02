// Walks through "Try it" in headless Chrome, from the first page to the page before Publish: the first own GPG key on two
// root cards and one day-to-day card, with the mistakes that a person makes on the way. It fails on a wrong heading, a
// console error, a policy violation, a page that is wider than the window, a request to another host, or a stored value.
// usage: node scripts/try-walk.mjs http://127.0.0.1:PORT/try/ [width height light|dark [folder for pictures]]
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
async function click(selector) {
  if (!(await evalJs(`(() => { const e = ${q(selector)}; if (!e) return false; e.click(); return true; })()`))) throw new Error(`nothing at ${selector} on "${await heading()}"`);
  await sleep(40);
}
/** A button or a link by its words. */
async function press(words) {
  const found = await evalJs(`(() => { const e = [...document.querySelectorAll('main button, main a, header button, header a, .bar button')].find((x) => x.textContent.trim() === ${JSON.stringify(words)}); if (!e) return false; e.click(); return true; })()`);
  if (!found) throw new Error(`no "${words}" on "${await heading()}"`);
  await sleep(40);
}
async function type(selector, text) {
  await evalJs(`(() => { const e = ${q(selector)}; e.focus(); e.value = ''; })()`);
  await send('Input.insertText', { text });
}
const shot = async (name) => {
  await sleep(450);
  const wide = await evalJs('document.documentElement.scrollWidth - document.documentElement.clientWidth');
  if (wide > 0) expect(false, `${name}: ${wide} px wider than the window`);
  for (const button of await astray(evalJs)) expect(false, `${name}: ${button}`);
  if (!folder) return;
  const { data } = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(folder, `${name}.png`), Buffer.from(data, 'base64'));
};
const has = async (words, what) => expect((await evalJs('document.querySelector("main").innerText')).replace(/\s+/g, ' ').includes(words), what);
const focused = (selector) => evalJs(`document.activeElement === ${q(selector)}`);
const plug = (name, state) => click(`.plugbtn[aria-label^="${name}, ${state}"]`);
const newCard = () => plug('new card', 'not plugged in');
const touch = () => evalJs(`document.querySelector('.is-wait').closest('.lane-art').querySelector('.touchbtn').click()`);
const PHRASE = 'made up words only here';

try {
  await send('Emulation.setDeviceMetricsOverride', { width: +width, height: +height, deviceScaleFactor: 1, mobile: +width < 600 });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('ritueel-mode', ${JSON.stringify(light)})` });
  await send('Page.navigate', { url: base });
  await see('What do you want to make?');
  await shot('01-first');

  await click('main a[href^="#/make/"]');
  await see('This is what you will have.');
  await has('root-a', 'the result names the cards');
  expect(await focused('h1'), 'the focus is on the heading of the new page');
  await shot('02-result');
  await click('input[name=place][value=file]');
  await sleep(100);
  await has('A file can be copied without a trace', 'a locked file says its risk');
  await shot('03-result-file');
  await click('input[name=place][value=cards]');
  await has('Before you start', 'the page says what to have ready');
  await click('input[name=old][value=yes]');
  await sleep(100);
  await press('This is what I want');
  await see('This is what we will do.');
  await sleep(100);
  await shot('04-plan');

  await press('Start');
  await see('Open your old key.');
  await shot('05-old-key');
  await press('Open the old key');
  await has('Type the passphrase.', 'an empty passphrase is refused');
  expect(await focused('#old-passphrase'), 'the focus is on the field with the problem');
  await shot('06-old-key-error');
  await type('#old-passphrase', PHRASE);
  await press('Open the old key');
  await see('Choose one passphrase.');
  await shot('07-passphrase');
  await type('#passphrase', PHRASE);
  await type('#passphrase-again', `${PHRASE} not`);
  await press('Continue');
  await has('The two are not the same', 'two different passphrases are refused');
  await type('#passphrase-again', PHRASE);
  await press('Continue');

  await see('Plug in a new card.');
  await shot('08-plug-root-a');
  await plug('new card', 'not plugged in');
  await press('Plug in one more new card');
  await see('Which card becomes root-a?');
  await shot('09-which-card');
  await click('main input[type=radio]');
  await evalJs(`[...document.querySelectorAll('main button')].find((x) => x.textContent.trim().startsWith('Use ')).click()`);
  await see('How does this card look?');
  await shot('09b-how-it-looks');
  await press('Skip');
  await see('This card becomes root-a.');
  expect(await focused('h1'), 'after the page about the look, the focus is on the heading of the page with the PIN');
  // The card that was not picked is taken out: it is the second of the two.
  await evalJs(`[...document.querySelectorAll('.plugbtn[aria-label^="new card, plugged in"]')].at(-1).click()`);
  await has('6 to 8 characters: the card accepts no other length. This is not the PIN you use for websites.', 'the PIN of a root card says its size and which PIN it is');
  await shot('10-pin');
  await type('#pin-root-a', '1234');
  await press('Make root-a ready');
  await has('Too short. 6 to 8 characters: the card accepts no other length.', 'a short PIN says why');
  await shot('10b-pin-short');
  await type('#pin-root-a', '123456');
  await press('Make root-a ready');
  await see('Touch root-a.');
  await shot('11-touch');
  await press('Let the touch time run out');
  await see('The touch came too late.');
  await shot('12-missed');
  await press('Continue with root-a');
  await see('Touch root-a.');
  await touch();
  await see('root-a is ready.');
  await shot('13-ready');

  await see('Plug in a second new card.');
  await press('Stop for now');
  await see('Your plan stopped at root-b.');
  await shot('14-stopped');
  await type('#passphrase', 'something else');
  await press('Continue with root-b');
  await has('This is not your passphrase.', 'a wrong passphrase does not open ritueel');
  await type('#passphrase', PHRASE);
  await press('Continue with root-b');
  await see('Plug in a second new card.');
  await newCard();
  await see('How does this card look?');
  await press('Skip');
  await see('This card becomes root-b.');
  await type('#pin-root-b', '654321');
  await press('Make root-b ready');
  await see('Touch root-b.');
  await touch();
  await see('Choose two places for files.');
  await shot('16-places');
  await press('Use these two places');
  await see('Say yes to this plan.');
  await shot('17-yes');
  await type('#yes-name', 'yes');
  await press('Yes, start');
  await has('Type the name as it is written here.', 'a yes needs the name');
  await type('#yes-name', 'Person Example');
  await press('Yes, start');

  await see('Make the two main keys.');
  await press('Plug in one more new card');
  await see('Unplug the new card.');
  await shot('18-three-cards');
  await plug('new card', 'plugged in');
  await see('Make the two main keys.');
  await shot('19b-main-pin');
  await has('The PIN of root-a', 'after a stop the PIN is asked again');
  await type('#pin-root-a', '123');
  await type('#old-passphrase', PHRASE);
  await press('Begin');
  await has('No try is spent.', 'a PIN of the wrong size spends no try');
  await type('#pin-root-a', '111111');
  await press('Begin');
  await has('Wrong PIN. 2 tries left.', 'a wrong PIN says how many tries are left');
  await shot('19c-main-pin-wrong');
  await type('#pin-root-a', '123456');
  await press('Begin');
  await see('Touch root-a.');
  await shot('20-main-touch');
  await plug('root-b', 'plugged in');
  await see('root-b was unplugged.');
  await shot('21-unplugged');
  await press('Continue with root-a and root-b');
  await see('Plug in root-b.');
  await plug('root-b', 'not plugged in');
  await see('Make the two main keys.');
  await press('Begin');
  await see('Touch root-a.');
  for (let i = 0; i < 20; i++) await touch();
  await see('The two main keys are made.');
  await shot('23-main-done');

  await see('Save the files that can end a key.');
  await shot('24-files');
  await press('Save the second copy');
  await see('Saved in both places.');
  await see('Plug in a third new card.');
  await newCard();
  await see('How does this card look?');
  await press('Skip');
  await see('This card becomes day-a.');
  await has('At least 6 characters: gpg accepts no shorter one. Letters too.', 'the GPG PIN says its size and who wants it');
  await shot('26-day-pin');
  await type('#pin-day-a', 'letters are fine here');
  await press('Make day-a ready');
  await see('Touch day-a.');
  await touch();
  await see('Make the keys of day-a.');
  await shot('28-day-ready');
  await plug('root-a', 'plugged in');
  await see('Plug in root-a.');
  await has('ritueel sees root-b. This step needs root-a.', 'a wrong card is named');
  await shot('27-wrong-card');
  await plug('root-a', 'not plugged in');
  await see('Make the keys of day-a.');
  await press('Begin');
  await see('Touch day-a.');
  await shot('29-day-touch');
  await press('Do the touches of this step');
  await see('day-a can now sign, log in and open mail.');
  await shot('30-day-done');
  await see('Publish your new keys?');
  await shot('31-publish');
  await press('Stop for now');
  await see('You are in part 4 of 5: Publish.');
  await type('#passphrase', PHRASE);
  await press('Continue');
  await see('Publish your new keys?');
  await click('main input[name=yes]');
  await press('Publish');
  await see('Your keys are published.');
  await shot('32-published');
  await press('Go on');
  await see('Use day-a on this computer.');
  await shot('32b-use');
  await press('Done');
  await see('Put the root cards away.');
  await press('Finish');
  await see('Five things are left.');
  await shot('33-after');

  const jump = (id) =>
    evalJs(`(() => { const s = document.querySelector('.bar select'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(s, ${JSON.stringify(id)}); s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await jump('main');
  await see('Make the two main keys.');
  await shot('19-main-ready');
  await jump('made');
  await see('Your keys are in order.');
  await shot('40-keys');
  await press('Cards');
  await see('Your cards.');
  await shot('41-cards');
  await jump('left');
  await see('Four things are left.');
  await has('Use day-a on this computer', 'setting up the computer is left to do');
  await shot('42-left');
  await press('It is there now');
  await see('Three things are left.');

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
