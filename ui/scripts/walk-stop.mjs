// Walks through the lists of the touches in "Try it" in headless Chrome, and stops in the middle of them: of the two main keys (a
// late touch, a card that is unplugged, and both), of the second day-to-day card, of a root, and "Stop for now" with a reload.
// After each stop it looks at what is kept and what is still to do, goes on, and finishes the step. It fails on a wrong
// heading, a missing sentence, a line that waits and is not in sight, a console error, a policy violation, a page that is
// wider than the window, a request to another host, or a stored value.
// usage: node scripts/walk-stop.mjs http://127.0.0.1:PORT/try/ [width height light|dark [folder for pictures]]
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
const text = async () => (await evalJs('document.querySelector("main").innerText')).replace(/\s+/g, ' ');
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
async function type(selector, words) {
  await evalJs(`(() => { const e = ${q(selector)}; e.focus(); e.value = ''; })()`);
  await send('Input.insertText', { text: words });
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
const has = async (words, what) => expect((await text()).includes(words), what);
const hasNot = async (words, what) => expect(!(await text()).includes(words), what);
const plug = (name, state) => click(`.plugbtn[aria-label^="${name}, ${state}"]`);
const touch = () => evalJs(`document.querySelector('.is-wait').closest('.lane-art').querySelector('.touchbtn').click()`);
const touches = async (count) => {
  for (let i = 0; i < count; i++) await touch();
  await sleep(60);
};
const jump = (id) =>
  evalJs(`(() => { const s = document.querySelector('.bar select'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(s, ${JSON.stringify(id)}); s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
/** Types what the page asks for before the touches. */
const begin = async (button) => {
  for (const name of ['root-a', 'root-b', 'day-a', 'day-b']) if (await evalJs(`!!${q(`#pin-${name}`)}`)) await type(`#pin-${name}`, name.startsWith('root') ? '123456' : 'letters are fine here');
  for (const field of ['#old-passphrase', '#passphrase']) if (await evalJs(`!!${q(field)}`)) await type(field, PHRASE);
  await press(button);
};
const PHRASE = 'made up words only here';
/** The card is back. ritueel asks for the PIN again when it does not have it any more. */
const goOn = async () => {
  await sleep(100);
  if ((await heading()) !== 'Touch root-a.') await begin('Begin');
  await see('Touch root-a.');
};

/** The list of the page: its lines, how many have a green mark, how many say "again", and which one waits. */
const list = () =>
  evalJs(`(() => {
    const lines = [...document.querySelectorAll('main ol > li')].filter((l) => !l.closest('nav'));
    const wait = lines.find((l) => l.hasAttribute('data-say'));
    const bar = document.querySelector('.bar');
    const box = wait?.getBoundingClientRect();
    return {
      lines: lines.length,
      done: lines.filter((l) => l.textContent.includes('(done)')).length,
      again: lines.filter((l) => [...l.querySelectorAll('small')].some((s) => s.textContent === 'again')).length,
      waits: wait?.textContent ?? '',
      seen: !box || (box.top >= 0 && box.bottom <= (bar ? bar.getBoundingClientRect().top : innerHeight) + 1),
    };
  })()`);
async function expectList({ lines, done, again = 0, waits = '' }, what) {
  await sleep(120);
  const now = await list();
  expect(now.lines === lines && now.done === done && now.again === again && (waits ? now.waits.includes(waits) : !now.waits), `${what}: ${done} of ${lines} lines are done, ${again} again, ${waits ? `"${waits}" waits` : 'nothing waits'}${now.lines === lines && now.done === done && now.again === again ? '' : ` (saw ${JSON.stringify(now)})`}`);
  if (waits) expect(now.seen, `${what}: the line that waits is in sight`);
}
/** The page after a stop: the reason, what is still to do, and one button that says where the goal goes on. */
async function expectStop({ go, kept, why = 'ritueel never goes on in the middle of making a key, because it cannot prove what the card did.' }, what) {
  await has('Still to do', `${what}: the page says what is still to do`);
  await hasNot('Try again', `${what}: no button says "Try again"`);
  await has(why, `${what}: the page says why the step starts again`);
  if (kept) await has(kept, `${what}: the page says what is kept`);
  expect(await evalJs(`[...document.querySelectorAll('main .MuiButton-contained.MuiButton-colorPrimary')].map((b) => b.textContent.trim()).join('|') === ${JSON.stringify(go)}`), `${what}: the one main button says "${go}"`);
}

async function mainKeys() {
  await jump('main');
  await see('Make the two main keys.');
  await expectList({ lines: 8, done: 0 }, 'before the main keys');
  await has('What your touches confirm', 'the list has its heading');
  await shot('01-main-before');
  await begin('Begin');
  await see('Touch root-a.');
  await expectList({ lines: 8, done: 0, waits: 'root-a: set up the card' }, 'the first touch');
  await touches(1);
  await shot('02-main-first-line');
  await touches(3);
  await see('Touch root-b.');
  await expectList({ lines: 8, done: 2, waits: 'root-b: set up the card' }, 'after four touches');
  await has('Touch 5 of 20', 'the page counts the touches');
  // Another card is touched: the step goes on, and no sentence comes.
  await hasNot('You touched another card', 'nothing is said about another card');
  await touches(1);
  await shot('03-main-middle');
  await press('Let the touch time run out');
  await see('The touch came too late.');
  await expectStop({ go: 'Continue with root-a and root-b', kept: 'Kept' }, 'a late touch');
  await expectList({ lines: 8, done: 0, again: 2 }, 'after the late touch');
  await shot('04-main-late');
  await press('Continue with root-a and root-b');
  await see('Touch root-a.');
  await expectList({ lines: 8, done: 0, waits: 'root-a: set up the card' }, 'the step from its first touch');
  await touches(9);
  await plug('root-b', 'plugged in');
  await see('root-b was unplugged.');
  await expectStop({ go: 'Continue with root-a and root-b' }, 'an unplugged card');
  await shot('05-main-unplugged');
  await press('Continue with root-a and root-b');
  await see('Plug in root-b.');
  await plug('root-b', 'not plugged in');
  await goOn();
  await touches(17);
  await shot('06-main-last-line');
  await touches(3);
  await see('The two main keys are made.');
  await expectList({ lines: 8, done: 8 }, 'after the main keys');
  await shot('07-main-done');
  await see('Save the files that can end a key.');
  await has('Now it saves the second copy in your other place.', 'the second copy is saved at the end');
}

async function secondDayCard() {
  await jump('day-two');
  await see('Make the keys of day-b.');
  await shot('10-day-before');
  await begin('Begin');
  await see('Touch day-b.');
  await touches(2);
  await shot('11-day-middle');
  await press('Let the touch time run out');
  await see('The touch came too late.');
  await expectStop({ go: 'Continue with day-b', kept: 'day-a can now sign, log in and open mail' }, 'the second day-to-day card');
  await has('root-a and root-b: the two main keys are made', 'the main keys are kept');
  await shot('12-day-late');
  await press('Continue with day-b');
  await see('Touch day-b.');
  await press('Do the touches of this step');
  await see('day-b can now sign, log in and open mail.');
  await shot('13-day-done');
  await jump('day-two-cloud');
  await see('Make the keys of day-b.');
  await has('no touch', 'the main key in the cloud has a line without a touch');
  await shot('14-day-cloud-before');
  await begin('Begin');
  await see('Touch day-b.');
  await touches(2);
  await shot('15-day-cloud-middle');
}

async function root() {
  await jump('root-keys');
  await see('Make the two root keys.');
  await has('signs its own certificate', 'a root key signs its own certificate');
  await shot('20-root-before');
  await begin('Begin');
  await see('Touch root-a.');
  await touches(6);
  await shot('21-root-middle');
  await plug('root-a', 'plugged in');
  await see('root-a was unplugged.');
  await expectStop({ go: 'Continue with root-a and root-b' }, 'a root');
  await shot('22-root-unplugged');
  await press('Continue with root-a and root-b');
  await see('Plug in root-a.');
  await plug('root-a', 'not plugged in');
  await goOn();
  await press('Do the touches of this step');
  await see('The two root keys are made.');
}

/** A locked root card: its page and its unlock, with a plan and without, and the two pages that end a plan. */
async function lockedCard() {
  const go = async (hash) => {
    await evalJs(`location.hash = ${JSON.stringify(hash)}`);
    await sleep(100);
  };
  const unlock = async () => {
    await press('Unlock root-a');
    await see('Unlock root-a.');
    await shot('41-unlock-form');
    await type('#passphrase', PHRASE);
    await type('#pin-root-a', '246802');
    await type('#pin-again', '246802');
    await type('#yes-name', 'root-a');
    await press('Unlock root-a');
  };
  await jump('locked');
  await see('Your plan stopped at root-a and root-b.');
  await shot('39-locked-home');
  await press('Unlock root-a');
  await see('root-a is locked.');
  await shot('40-locked');
  await unlock();
  await sleep(200);
  expect((await heading()) !== 'Unlock root-a.', 'the unlock is done, and the plan goes on');

  await jump('locked');
  await go('#/end-plan');
  await see('End this plan?');
  await shot('42-end-plan');
  await press('End this plan');
  await see('What do you want to make?');
  await shot('43-ended');
  await go('#/wrong-card/root-a/locked');
  await see('root-a is locked.');
  await shot('44-locked-no-plan');
  await unlock();
  await see('root-a is unlocked.');
  await shot('45-unlocked');
}

const stored = () => evalJs('JSON.stringify([Object.keys(localStorage), sessionStorage.length, document.cookie])');
async function stopForNow() {
  await jump('main');
  await see('Make the two main keys.');
  await begin('Begin');
  await see('Touch root-a.');
  await touches(5);
  await press('Stop for now');
  await see('Your plan stopped at root-a and root-b.');
  await expectStop({ go: 'Continue with root-a and root-b', kept: 'Kept' }, 'Stop for now');
  await has('Then: ', 'Home says which parts come after');
  await shot('30-home-stopped');
  await begin('Continue with root-a and root-b');
  await see('Make the two main keys.');
  await press('Stop for now');
  await see('Your plan stopped at root-a and root-b.');
  // "Try it" keeps nothing, so a reload is a new start of it. What ritueel shows when it is started again has its own places
  // in the controls.
  await send('Page.reload');
  await sleep(300);
  await see('What do you want to make?');
  expect((await stored()) === '[["ritueel-mode"],0,""]', 'a stopped goal is not stored in the browser');
  for (const [id, at, name] of [
    ['closed-main', 'root-a and root-b', '31-home-main'],
    ['closed-day', 'day-b', '32-home-day'],
    ['closed-root', 'root-a and root-b', '33-home-root'],
  ]) {
    await jump(id);
    await see(`Your plan stopped at ${at}.`);
    await expectStop({ go: `Continue with ${at}`, kept: 'Kept' }, `started again, ${id}`);
    expect((await list()).again > 0, `started again, ${id}: a finished line says "again"`);
    await shot(name);
    await press(`Continue with ${at}`);
    await has('Type your passphrase.', `started again, ${id}: the passphrase is asked`);
    await begin(`Continue with ${at}`);
    await sleep(100);
    expect(['Make the two main keys.', 'Make the keys of day-b.', 'Make the two root keys.'].includes(await heading()) || (await heading()).startsWith('Plug in '), `started again, ${id}: the goal goes on at its step`);
  }
}

try {
  await send('Emulation.setDeviceMetricsOverride', { width: +width, height: +height, deviceScaleFactor: 1, mobile: +width < 600 });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('ritueel-mode', ${JSON.stringify(light)})` });
  await send('Page.navigate', { url: base });
  await see('What do you want to make?');
  for (const part of [mainKeys, secondDayCard, root, stopForNow, lockedCard]) {
    try {
      await part();
      expect(true, part.name);
    } catch (e) {
      expect(false, `${part.name}: ${e.message}`);
    }
  }
  const seen = JSON.parse(await evalJs('JSON.stringify(performance.getEntriesByType("resource").map((r) => r.name))'));
  expect(seen.length > 0 && seen.every((url) => url.startsWith(base)), `all ${seen.length} requests go to the server of the page`);
  expect((await stored()) === '[["ritueel-mode"],0,""]', 'nothing is stored but light or dark');
} catch (e) {
  expect(false, e.message);
}
for (const problem of problems) expect(false, problem);
await close();
console.log(failures.length ? `${failures.length} FAILED` : 'ALL PASS', width, height, light);
process.exitCode = failures.length ? 1 : 0;
