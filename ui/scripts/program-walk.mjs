// Walks through the built page of the program in headless Chrome, from the first page to the end of the first own GPG key. The
// program is played by scripts/play-program.ts, and this script does the rest that the window does: it leaves the page for each
// question, answers it, and loads the page anew at the address where it was. Then it lets the program say "not now", answer
// something wrong, answer late, and go away. It fails on a wrong heading, a console error, a policy violation, a page that is
// wider than the window, a request to another host, a stored value, or a secret in a message.
// usage: node scripts/program-walk.mjs [width height light|dark [folder for pictures]]     (after npm run build:program)
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';
import { astray, launch, sleep } from './cdp.mjs';

const [width = '1280', height = '800', light = 'light', folder] = process.argv.slice(2);
if (folder) mkdirSync(folder, { recursive: true });
const files = process.env.OUT_DIR ?? fileURLToPath(new URL('../../internal/window/apppage/files/app', import.meta.url));
// Vite only reads the TypeScript of the played program here. It serves nothing.
const vite = await createServer({ configFile: false, root: fileURLToPath(new URL('..', import.meta.url)), appType: 'custom', logLevel: 'error', server: { middlewareMode: true, hmr: false, ws: false, watch: null }, optimizeDeps: { noDiscovery: true, include: [] } });
const { playProgram } = await vite.ssrLoadModule('/scripts/play-program.ts');
const play = await playProgram({ files });
const { controls, engine } = play.made;

const { send, evalJs, close, problems } = await launch();
const failures = [];
const expect = (good, what) => {
  if (!good) failures.push(what);
  console.log(good ? 'PASS ' : 'FAIL ', what);
};

const q = (selector) => `document.querySelector(${JSON.stringify(selector)})`;
const heading = () => evalJs(`document.querySelector('main h1')?.textContent ?? ''`);
async function until(what, is) {
  const end = Date.now() + 20_000;
  while (!(await is())) {
    if (Date.now() > end) throw new Error(`${what}: not in time, on "${await heading()}"`);
    await sleep(40);
  }
}
const see = (want) => until(`the heading "${want}"`, async () => (await heading()) === want);
const says = (words) => until(`the words "${words}"`, async () => (await evalJs('document.body.innerText')).replace(/\s+/g, ' ').includes(words));
async function press(words) {
  const button = `[...document.querySelectorAll('main button, main a, header button, header a')].find((x) => x.textContent.trim() === ${JSON.stringify(words)})`;
  await until(`the button "${words}"`, () => evalJs(`!!${button}`));
  await evalJs(`${button}.click()`);
}
const click = async (selector) => {
  await until(selector, () => evalJs(`!!${q(selector)}`));
  await evalJs(`${q(selector)}.click()`);
};
const shot = async (name) => {
  await sleep(300);
  const wide = await evalJs('document.documentElement.scrollWidth - document.documentElement.clientWidth');
  if (wide > 0) expect(false, `${name}: ${wide} px wider than the window`);
  for (const button of await astray(evalJs)) expect(false, `${name}: ${button}`);
  if (!folder) return;
  const { data } = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(folder, `${name}.png`), Buffer.from(data, 'base64'));
};
/** What the window does with a question: away from the page, the answers of the person one after the other, and back. */
async function question(kind, ...answers) {
  await until(`the question "${kind}"`, () => play.asked()?.kind === kind);
  const at = await evalJs('location.href');
  await send('Page.navigate', { url: 'about:blank' });
  await until('the page is left', async () => (await evalJs('location.href')) === 'about:blank');
  let wrong = [];
  for (const fields of answers) wrong = play.answer(fields);
  if (!answers.length) play.refuse();
  expect(!wrong.length, `the answer to "${kind}" is taken`);
  await send('Page.navigate', { url: at });
  await until('the page is there again', async () => (await evalJs('location.href')).startsWith(play.origin) && (await heading()) !== '');
}
const newCard = () => controls.plug(engine.view().cards.find((c) => !c.name && !c.plugged).id);
const card = (name) => controls.plug(engine.view().cards.find((c) => c.name === name).id);
const touch = () => controls.touch(engine.view().goal.now.waits.id);

const PHRASE = 'made up words only here';
const OLD = 'words of the old key';
const PINS = { 'root-a': '48129151', 'root-b': '59163720', 'day-a': 'longer PIN 7 with letters' };
const pins = (...names) => Object.fromEntries(names.map((name) => [`pin-${name}`, PINS[name]]));

try {
  await send('Emulation.setDeviceMetricsOverride', { width: +width, height: +height, deviceScaleFactor: 1, mobile: +width < 600 });
  await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: light }] });

  // The program takes long: the page is empty for a moment, then says that it waits, and goes on by itself.
  play.meddle = (path) => path === '/view';
  await send('Page.navigate', { url: `${play.origin}/` });
  await see('ritueel does not answer yet.');
  await shot('01-slow');
  play.meddle = undefined;
  await send('Page.navigate', { url: 'about:blank' });
  await send('Page.navigate', { url: `${play.origin}/` });
  await see('What do you want to make?');
  expect(await evalJs(`document.activeElement === ${q('main h1')}`), 'the focus is on the heading of a page that was loaded anew');
  expect((await evalJs('document.documentElement.hasAttribute("data-dark")')) === (light === 'dark'), 'light or dark is what the computer says');
  await shot('02-first');

  // The plan of a goal that the program says is not built: it stands there, with the reason and without a start.
  const { preview } = engine;
  engine.preview = async (want) => {
    const said = await preview(want);
    return { ...said, plan: { ...said.plan, canStart: false, why: 'ritueel cannot make a certificate root in this window yet.' } };
  };
  await evalJs(`location.hash = '#/make/root'`);
  await see('This is what you will have.');
  await press('This is what I want');
  await see('This is what we will do.');
  await says('ritueel cannot make a certificate root in this window yet.');
  expect(await evalJs(`![...document.querySelectorAll('main button')].some((x) => x.textContent.trim() === 'Start')`), 'a goal that is not built has no start');
  engine.preview = preview;

  await evalJs(`location.hash = '#/make/gpg'`);
  await see('This is what you will have.');
  await click('input[name=days][value="2"]');
  await says('day-b');
  await click('input[name=days][value="1"]');
  await click('input[name=old][value=yes]');
  await sleep(150);
  await press('This is what I want');
  await see('This is what we will do.');
  await says('Have ready:');
  await send('Page.reload');
  await see('This is what we will do.');
  expect((await evalJs('location.hash')) === '#/make/gpg/plan?place=cards&days=1&old=true&oldSaid=true&cloudSign=false', 'the choices stay in the address');
  await shot('03-plan');

  // Two presses of one button are one wish.
  await until('the button "Start"', () => evalJs(`[...document.querySelectorAll('main button')].some((x) => x.textContent.trim() === 'Start')`));
  await evalJs(`(() => { const e = [...document.querySelectorAll('main button')].find((x) => x.textContent.trim() === 'Start'); e.click(); e.click(); })()`);
  await see('Open your old key.');
  expect(play.heard.filter((m) => m.startsWith('POST /act')).length === 1, 'a double click is one wish');
  await shot('04-old-key');
  await press('Open the old key');
  await question('old-key', { 'old-passphrase': OLD });
  await see('Choose one passphrase.');
  await shot('05-passphrase');
  await press('Continue');
  await question('new-passphrase', { passphrase: PHRASE, 'passphrase-again': 'not the same' }, { passphrase: PHRASE, 'passphrase-again': PHRASE });

  await see('Plug in a new card.');
  newCard();
  await see('How does this card look?');
  await press('Skip');
  await see('This card becomes root-a.');
  await shot('06-new-card');
  await press('Make root-a ready');
  await question('new-pin', pins('root-a'));
  await see('Touch root-a.');
  await shot('07-touch');
  expect(await evalJs(`!document.querySelector('.is-wait').closest('button') && !document.querySelector('.plugbtn, .touchbtn, .bar')`), 'the mouse cannot touch or unplug a drawn card');
  controls.timeRunsOut();
  await see('The touch came too late.');
  await press('ritueel.id/help#touch-late');
  await until('the link', () => play.links.length === 1);
  expect(JSON.stringify(play.links) === '[{"page":"help","code":"touch-late"}]' && (await heading()) === 'The touch came too late.', 'the program opens a link, by its name, and the page stays');
  await press('Continue with root-a');
  await see('Touch root-a.');
  touch();
  await see('Plug in a second new card.');

  await press('Stop for now');
  await see('Your plan stopped at root-b.');
  await shot('08-stopped');
  await press('Continue with root-b');
  await question('open');
  await see('Your plan stopped at root-b.');
  await press('Continue with root-b');
  await question('open', { passphrase: 'something else' }, { passphrase: PHRASE });
  await see('Plug in a second new card.');
  newCard();
  await press('Skip');
  await press('Make root-b ready');
  await question('new-pin', pins('root-b'));
  await see('Touch root-b.');
  touch();
  await see('Choose two places for files.');
  await shot('09-places');
  // The page that chooses a folder: what the program lists goes through the check of its form, and back come only its names.
  await press('Change');
  await see('Choose a folder for a copy.');
  await press('DocumentsFolder');
  await press('keysfolder');
  await shot('09-choose');
  await press('Use this folder');
  await see('Choose two places for files.');
  await says('Folder Documents/keys');
  await press('Use these two places');
  await see('Say yes to this plan.');
  await shot('10-yes');
  await press('Ask for my yes');
  await question('yes',{ 'yes-name': 'Person Example' });

  await see('Make the two main keys.');
  await shot('11-main');
  await press('Begin');
  await question('begin', { ...pins('root-a', 'root-b'), 'old-passphrase': OLD });
  await see('Touch root-a.');
  await shot('12-main-touch');
  card('root-b');
  await see('root-b was unplugged.');
  card('root-b');
  await press('Continue with root-a and root-b');
  await see('Touch root-a.');
  controls.allTouches();
  await see('Save the files that can end a key.');
  await press('Save the second copy');
  await see('Plug in a third new card.');
  newCard();
  await press('Skip');
  await press('Make day-a ready');
  await question('new-pin', pins('day-a'));
  await see('Touch day-a.');
  touch();
  await see('Make the keys of day-a.');
  await press('Begin');
  await see('Touch day-a.');
  controls.allTouches();
  await see('Publish your new keys?');
  await shot('13-publish');
  await press('Ask for my yes');
  await question('send',{ yes: 'on' });
  await see('Your keys are published.');
  await press('Go on');
  await see('Use day-a on this computer.');
  await shot('13b-use');
  await press('Done');
  await see('Put the root cards away.');
  await press('Finish');
  await see('Five things are left.');
  await shot('14-after');
  expect((await evalJs('location.hash')) === '#/keys', 'after the goal the address is the one of the first page');

  // The things that can go wrong. Each one leaves a page that says what to do.
  play.meddle = (path, answer) => path === '/act' && !!answer.writeHead(409).end();
  await press('It is there now');
  await says('ritueel cannot do that now.');
  await shot('15-not-now');
  play.meddle = (path, answer) => path === '/act' && !!answer.writeHead(500).end();
  await press('It is there now');
  await says('Something went wrong in ritueel.');
  play.meddle = undefined;
  await press('It is there now');
  await see('Four things are left.');
  await until('the note is gone', async () => !(await evalJs('document.body.innerText')).includes('Something went wrong'));

  const seen = JSON.parse(await evalJs('JSON.stringify(performance.getEntriesByType("resource").map((r) => r.name))'));
  expect(seen.length > 0 && seen.every((url) => url.startsWith(play.origin)), `all ${seen.length} requests go to the program`);
  expect((await evalJs('JSON.stringify([localStorage.length, sessionStorage.length, document.cookie])')) === '[0,0,""]', 'nothing is stored');

  play.meddle = (path, answer) => path === '/view' && !!answer.writeHead(200, { 'Content-Type': 'application/json' }).end('{"number":999999,"view":{"owners":null}}');
  controls.plug(engine.view().cards[0].id);
  await see('This window cannot show what ritueel says.');
  await shot('16-broken');
  play.meddle = undefined;
  await send('Page.navigate', { url: 'about:blank' });
  await send('Page.navigate', { url: `${play.origin}/` });
  // The card that was plugged in must go to its place again.
  await see('Five things are left.');
  const sent = play.heard.join('\n');
  for (const secret of [PHRASE, OLD, 'something else', ...Object.values(PINS)]) expect(!sent.includes(secret), 'no message holds what was typed');
  await play.close();
  await see('ritueel does not answer any more.');
  await shot('17-lost');
  await press('Ask again');
  await see('ritueel does not answer any more.');
} catch (e) {
  expect(false, e.message);
  await play.close().catch(() => undefined);
}
// The browser writes each answer of 409 and 500 down, and the end of the server. They were asked for here. The third line is
// about the sandbox of the window's own policy (internal/window/serve.go), which is there for other things than this page.
const KNOWN = [/^log error: Failed to load resource: (the server responded with a status of (409|500)|net::ERR_)/, /^log warning: An iframe which has both allow-scripts and allow-same-origin/];
for (const problem of problems) if (!KNOWN.some((known) => known.test(problem))) expect(false, problem);
await close();
await vite.close();
console.log(failures.length ? `${failures.length} FAILED` : 'ALL PASS', width, height, light);
process.exit(failures.length ? 1 : 0);
