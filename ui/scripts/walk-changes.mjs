// Walks through what can happen to keys and cards that exist, in "Try it" in headless Chrome: the sheets, a lost card of one
// owner and of several, a day-to-day card, a new main key in each place, the day and the end of an old key, files and
// settings, opening keys, practising. It fails like try-walk.mjs: a wrong heading, a console error, a policy violation, a page
// that is wider than the window, a request to another host, or a stored value.
// usage: node scripts/walk-changes.mjs http://127.0.0.1:PORT/try/ [width height light|dark [folder for pictures]]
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
/** A button or a link by its words. A row or a tile is found by its title. */
/** The question about an old key has no answer set. A page that asks it gets one. */
async function sayOld() {
  await evalJs(`document.querySelector('input[name=old][value=yes]')?.click()`);
  await sleep(100);
}
async function press(words) {
  const found = await evalJs(
    `(() => { const same = (e) => e.textContent.trim() === ${JSON.stringify(words)}; const e = [...document.querySelectorAll('main button, main a, header button, header a, .bar button')].find((x) => same(x) || [...x.querySelectorAll('b, .text-big')].some(same)); if (!e) return false; e.click(); return true; })()`,
  );
  if (!found) throw new Error(`no "${words}" on "${await heading()}"`);
  await sleep(60);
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
  await sleep(80);
}
/** The whole page, so that a long sheet is seen in one picture. `view`: only what is in the window. */
const shot = async (name, view = false) => {
  await sleep(450);
  const wide = await evalJs('document.documentElement.scrollWidth - document.documentElement.clientWidth');
  if (wide > 0) expect(false, `${name}: ${wide} px wider than the window`);
  for (const button of await astray(evalJs)) expect(false, `${name}: ${button}`);
  if (!folder) return;
  const tall = view ? +height : Math.max(+height, await evalJs('document.documentElement.scrollHeight'));
  if (tall > +height) await send('Emulation.setDeviceMetricsOverride', { width: +width, height: tall, deviceScaleFactor: 1, mobile: +width < 600 });
  const { data } = await send('Page.captureScreenshot', { format: 'png' });
  if (tall > +height) await send('Emulation.setDeviceMetricsOverride', { width: +width, height: +height, deviceScaleFactor: 1, mobile: +width < 600 });
  writeFileSync(join(folder, `${name}.png`), Buffer.from(data, 'base64'));
};
const has = async (words, what) => expect((await evalJs('document.querySelector("main").innerText')).replace(/\s+/g, ' ').includes(words), what);
const focused = (selector) => evalJs(`document.activeElement === ${q(selector)}`);
/** Whether an element is in the window without scrolling, above the strip of "Try it". */
const inSight = (selector) => evalJs(`(() => { const r = ${q(selector)}.getBoundingClientRect(); return r.top >= 0 && r.bottom <= (document.querySelector('.bar')?.getBoundingClientRect().top ?? innerHeight); })()`);
const plug = (name, state = 'not plugged in') => click(`.plugbtn[aria-label^="${name}, ${state}"]`);
// A new card is asked how it looks, and the walk skips that.
const newCard = async () => {
  await plug('new card');
  await sleep(100);
  if ((await heading()) === 'How does this card look?') await press('Skip');
};
const touch = () => evalJs(`document.querySelector('.is-wait').closest('.lane-art').querySelector('.touchbtn').click()`);
const PHRASE = 'made up words only here';
const PIN = '123456';

async function start(first) {
  await see('This is what we will do.');
  await sleep(120);
  if (await evalJs(`!!${q('#passphrase')}`)) await type('#passphrase', PHRASE);
  await press('Start');
  await see(first);
}
/** `nth`: "" for the first new card of a goal, " second" for the next one. */
async function makeCard(name, nth = '', pin = PIN) {
  await see(`Plug in a${nth} new card.`);
  await newCard();
  await see(`This card becomes ${name}.`);
  await type(`#pin-${name}`, pin);
  await press(`Make ${name} ready`);
  await see(`Touch ${name}.`);
  await touch();
}
async function beginTouches(...cards) {
  for (const name of cards) if (await evalJs(`!!${q(`#pin-${name}`)}`)) await type(`#pin-${name}`, PIN);
  await press('Begin');
  await sleep(80);
  await press('Do the touches of this step');
}
const chooseTwoPlaces = async (name) => {
  await see('Choose two places for files.');
  if (name) await shot(name);
  await press('Use these two places');
};
const yes = async (name = 'Person Example') => {
  await see('Say yes to this plan.');
  await type('#yes-name', name);
  await press('Yes, start');
};
async function sayEnd(title, name, card, button) {
  await see(title);
  if (await evalJs(`!!${q(`#pin-${card}`)}`)) await type(`#pin-${card}`, PIN);
  await type('#end-name', name);
  await press(button);
  await see(`Touch ${card}.`);
  await press('Do the touches of this step');
}

async function sheets() {
  await jump('made');
  await see('Your keys are in order.');
  await press('Main key');
  await see('Your main key.');
  expect(await focused('h1'), 'the focus is on the heading of a sheet');
  await shot('01-key-main');
  await press('Renew for a year');
  await see('This is what we will do.');
  await sleep(120);
  await has('This goal is described here, but it cannot be played yet.', 'renewing is a plan to read');
  await shot('02-renew-plan');
  await press('Back to the key');
  await see('Your main key.');
  await press('Back to your keys');
  await see('Your keys are in order.');
  await press('Cards');
  await press('day-a');
  await see('The day-to-day card day-a.');
  await click('main input[type=checkbox]');
  await has('You ticked this on', 'the tick of the login key has its day');
  await shot('03-card-day');
}

async function lostDay() {
  await jump('made');
  await press('Cards');
  await press('day-a');
  await press('It is lost or stolen');
  await see('This is what we will do.');
  await sleep(120);
  await shot('10-lost-day-plan');
  await press('Start');
  await has('Type your passphrase.', 'a plan starts only with the passphrase');
  await start('Plug in root-a.');
  await shot('11-lost-day-plug');
  await plug('root-a');
  await see('End the keys of day-a?');
  if (+width > 980) expect(await inSight('.MuiButton-contained.MuiButton-colorError'), 'the button that ends the keys is seen without scrolling');
  await shot('12-lost-day-end', true);
  await type('#pin-root-a', '123');
  await type('#end-name', 'yes');
  await press('End the keys of day-a');
  await has('No try is spent.', 'a short PIN spends no try');
  await has('Type the name as it is written here.', 'the end of a key needs the name');
  await shot('13-lost-day-errors', true);
  await sayEnd('End the keys of day-a?', 'Person Example', 'root-a', 'End the keys of day-a');
  await see('The keys of day-a are ended.');
  await shot('14-lost-day-ended');
  await see('day-a is out of use.');
  await shot('15-lost-day-new-card');
  await press('Not now');
  await see('Put root-a back in its place.');
  await shot('16-lost-day-back');
  await press('It is back in its place');
  await see('Two things are left.');
  await has('You have no day-to-day card.', 'without a day-to-day card the first page says so');
  await has('Take the old login key of day-a off GitHub and off each server.', 'the login key of the lost card is left to take off');
  await shot('17-lost-day-after');
  await press('It is done');
  await see('One thing is left.');
  await press('Add a day-to-day card');
  await see('This is what we will do.');
}

async function addCard() {
  await jump('made');
  await press('Add a key');
  await see('Which key do you want to add?');
  await shot('20-add');
  await press('A day-to-day card');
  await see('This is what we will do.');
  await sleep(120);
  await shot('21-add-plan');
  await start('Plug in a new card.');
  await makeCard('day-b', '', 'letters are fine');
  await yes();
  await see('Plug in root-a.');
  await plug('root-a');
  await see('Make the keys of day-b.');
  await shot('22-add-keys');
  await beginTouches('root-a');
  await see('day-b can now sign, log in and open mail.');
  await see('Publish the keys of day-b?');
  await click('main input[name=yes]');
  await press('Publish');
  await see('The keys of day-b are published.');
  await press('Go on');
  await see('Put root-a back in its place.');
  await press('It is back in its place');
  await see('One thing is left.');
  await has('Your public key changed. See where others find it.', 'the goal goes through to its end');
}

async function shared() {
  await jump('owners');
  await see('One thing is left.');
  await shot('30-owners-keys');
  await press('Cards');
  await see('Your cards.');
  await shot('31-owners-cards');
  await press('root-a');
  await see('The root card root-a.');
  await shot('32-card-shared');
  await press('It is lost or stolen');
  await see('This is what we will do.');
  await sleep(120);
  await shot('33-shared-plan');
  await start('Plug in root-b.');
  await plug('root-b');
  await sayEnd('End the published main key of Person Example on root-a?', 'Person Example', 'root-b', 'End this key');
  await see('End the root key of Person Example on root-a?');
  expect(!(await evalJs(`!!${q('#pin-root-b')}`)), 'the PIN is not asked twice in one goal');
  await shot('34-shared-second-yes', true);
  await sayEnd('End the root key of Person Example on root-a?', 'Example Home Root', 'root-b', 'End this key');
  await sayEnd('End the root key of Example Lab on root-a?', 'Example Lab Root', 'root-b', 'End this key');
  await see('Plug in a new card.');
  await makeCard('root-e');
  await chooseTwoPlaces('34b-shared-places');
  await see('Make the keys of root-e.');
  await shot('35-shared-new-card');
  await beginTouches('root-e');
  await see('root-e has its keys.');
  await see('Save the new files that can end a key.');
  await press('Save the second copy');
  await makeCard('day-c', ' second');
  await see('Make the keys of day-c.');
  await shot('36-shared-day');

  await jump('lost-after');
  await shot('37-lost-after-keys');
  await press('Cards');
  await see('Your cards.');
  await shot('38-lost-after-cards');
  await press('root-a');
  await see('The root card root-a.');
  await shot('39-card-lost');
  await jump('owners');
  await press('Bring it up to date');
  await see('This is what we will do.');
  await sleep(120);
  await shot('40-card-up');
  await jump('owners');
  await evalJs(`location.hash = '#/key/lab/root-main'`);
  await see('Your root keys.');
  await shot('41-key-root');
  await evalJs(`location.hash = '#/key/company/sign-a'`);
  await see('Your signing key sign-a.');
  await shot('42-key-sign');
  await press('It was stolen');
  await see('This is what we will do.');
  await sleep(120);
  await shot('43-sign-stolen');
  await evalJs(`location.hash = '#/key/me/service-example-nas'`);
  await see('The intermediate of example-nas.');
  await shot('44-key-service');
}

async function newKey() {
  await jump('made');
  await press('Main key');
  await press('On two new cards');
  await see('This is what you will have.');
  await sleep(120);
  await shot('50-new-cards-result');
  await sayOld();
  await press('This is what I want');
  await see('This is what we will do.');
  await sleep(120);
  await shot('51-new-cards-plan');
  await start('Plug in a new card.');
  await makeCard('root-c');
  await makeCard('root-d', ' second');
  await chooseTwoPlaces();
  await yes();
  await see('Make the two new main keys.');
  await shot('52-new-main-keys');
  await beginTouches('root-c', 'root-d');
  await see('The two new main keys are made.');
  await see('Save the new files that can end a key.');
  await shot('53-new-files');
  await press('Save the second copy');
  await see('Plug in root-a.');
  await plug('root-a');
  await see('The old main key signs for the new one.');
  await shot('54-old-signs');
  await beginTouches('root-a');
  await see('The old main key has signed for the new one.');
  await see('Plug in a third new card.');

  await jump('made');
  await press('Main key');
  await press('In a locked file');
  await see('This is what you will have.');
  await sleep(120);
  await has('A file can be copied without a trace', 'a locked file says its risk once, where it is chosen');
  await shot('55-new-file-result');
  await sayOld();
  await press('This is what I want');
  await start('Say yes to this plan.');
  await yes();
  await see('Make the new main key.');
  await shot('56-by-itself', true);
  await see('Your new main key is made.');
  await shot('57-by-itself-done', true);
  await see('Save your new main key in two places.');
  await jump('made');
  await press('Main key');
  await press('In a cloud key service');
  await see('This is what you will have.');
  await sleep(120);
  await sayOld();
  await press('This is what I want');
  await see('This is what we will do.');
  await sleep(120);
  await has('Here you can read the plan.', 'a new key in the cloud is a plan to read');
  await shot('58-new-cloud-plan');
}

async function endOld() {
  await jump('brought');
  await see('One thing is left.');
  await shot('60-brought-keys');
  await press('Choose the day');
  await see('On which day should your old GPG key end?');
  await shot('61-day');
  await press('Save the day');
  await has('Give the day, the month and the year.', 'an empty day is refused');
  expect(await focused('#end-day'), 'the focus is on the day');
  await type('#end-day', '30');
  await select('#end-month', '2');
  await select('#end-year', '2027');
  await press('Save the day');
  await has('Feb 2027 has no day 30.', 'a day that does not exist is refused');
  await shot('62-day-error');
  await type('#end-day', '28');
  await press('Save the day');
  await see('Your keys are in order.');
  await has('Valid until you end it, on 28 Feb 2027.', 'the day stands under the old key');
  await press('Old GPG key');
  await see('Your old GPG key.');
  await shot('63-key-brought');
  await press('End it');
  await see('This is what we will do.');
  await sleep(120);
  await has('You chose 28 Feb 2027, and today is', 'an early end says what it means');
  await shot('64-end-plan');
  await start('End the old GPG key?');
  await shot('65-end-brought', true);
  await type('#end-name', 'Person Example');
  await press('End the old GPG key');
  await see('The old GPG key is ended.');
  await shot('66-end-done', true);
  await see('Your keys are in order.');

  await jump('beside');
  await shot('67-beside-keys');
  await press('Main key');
  await see('Your main key.');
  await shot('68-key-main-with-old');
  await jump('due');
  await see('One thing is left.');
  await shot('69-due');
  await press('End the old key');
  await start('Plug in root-a.');
  await plug('root-a');
  await sayEnd('End the old main key?', 'Person Example', 'root-a', 'End the old main key');
  await see('Mark root-a and root-b as old.');
  await shot('70-old-cards');
  await press('Finish');
  await see('Your keys are in order.');
  await shot('71-after-end');
}

async function small() {
  await jump('owners');
  await press('Files and settings');
  await see('Files and settings.');
  await shot('80-files');
  await press('Use my keys on another computer');
  await see('Use my keys on another computer.');
  await shot('81-open');
  await press('Choose a folder');
  await see('Choose the folder of your keys.');
  // The page that chooses: a place, then one folder at a time. A row's words are its name and what it is.
  for (const row of ['personHome folder', 'backupfolder', 'ritueelfolder', 'example-clubfolder']) await press(row);
  await press('Use this folder');
  await has('ritueel found one owner in this folder.', 'the folder shows what is in it');
  await shot('82-open-found');
  await press('Open these keys');
  await see('One thing is left.');
  await has('Example Club', 'the owner of the folder is in the list');
  await press('Practise with test cards');
  await see('This is what we will do.');
  await sleep(120);
  await shot('83-practise');
}

/** A practice run on its steps and stopped, its step "Publish", and keys that came from another computer. */
async function joined() {
  await jump('practising');
  await see('Open your old key.');
  await shot('84-practising');
  await press('Stop for now');
  await press('Keys').catch(() => {});
  await sleep(120);
  await has('Practising ends here.', 'a stopped practice says what stopping does');
  await shot('85-practising-stopped');
  await press('Stop practising');
  await sleep(120);
  await shot('86-practising-ended');
  await jump('practising');
  await see('Open your old key.');
  await press('Stop practising');
  await sleep(120);
  await has('is ended.', 'the button in the head ends a practice');
  await jump('practising-publish');
  await see('Publishing is not part of practising.');
  await has('ritueel publishes nothing and asks no server', 'the page of a practice says why nothing is published');
  await shot('87-practising-publish');
  await jump('elsewhere');
  await press('Files and settings');
  await see('Files and settings.');
  await press('Use my keys on another computer');
  await see('Use my keys on another computer.');
  await press('Open these keys');
  await see('Your keys are on your list.');
  await shot('88-opened');
  await press('Use day-a on this computer');
  await sleep(120);
  await shot('89-use-day-a');
}

try {
  await send('Emulation.setDeviceMetricsOverride', { width: +width, height: +height, deviceScaleFactor: 1, mobile: +width < 600 });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('ritueel-mode', ${JSON.stringify(light)})` });
  await send('Page.navigate', { url: base });
  await see('What do you want to make?');
  for (const part of [sheets, lostDay, addCard, shared, newKey, endOld, small, joined]) {
    try {
      await part();
      expect(true, part.name);
    } catch (e) {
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
