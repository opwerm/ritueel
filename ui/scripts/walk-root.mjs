// Walks through the certificate root of "Try it" in headless Chrome: on two new cards, on the two root cards of a GPG key, in
// the cloud and in a locked file, with the mistakes that a person makes on the way, Home and the page of the root after each,
// and a root card that is lost. It fails on a wrong heading, a console error, a policy violation, a page that is wider than
// the window, a main button that is not in sight on a desktop, or a request to another host.
// usage: node scripts/walk-root.mjs http://127.0.0.1:PORT/try/ [width height light|dark [folder for pictures]]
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
  if (+width >= 981) {
    const below = await evalJs(`(() => { const b = document.querySelector('main .MuiButton-contained.MuiButton-colorPrimary'); const bar = document.querySelector('.bar'); return b ? Math.round(b.getBoundingClientRect().bottom - (bar ? bar.getBoundingClientRect().top : innerHeight)) : 0; })()`);
    if (below > 0) expect(false, `${name}: the main button is ${below} px below the window`);
  }
  if (!folder) return;
  const { data } = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(folder, `${name}.png`), Buffer.from(data, 'base64'));
};
const has = async (words, what) => expect((await text()).includes(words), what);
const hasNot = async (words, what) => expect(!(await text()).includes(words), what);
const focused = (selector) => evalJs(`document.activeElement === ${q(selector)}`);
const plug = (name, state) => click(`.plugbtn[aria-label^="${name}, ${state}"]`);
const touch = () => evalJs(`document.querySelector('.is-wait').closest('.lane-art').querySelector('.touchbtn').click()`);
const jump = (id) =>
  evalJs(`(() => { const s = document.querySelector('.bar select'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(s, ${JSON.stringify(id)}); s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
const result = async (place) => {
  await evalJs(`location.hash = '#/make/root'`);
  await see('This is what you will have.');
  await click(`input[name=place][value=${place}]`);
  await sleep(120);
};
const PHRASE = 'made up words only here';
const NAME = 'Example Lab Root';
const newCard = async (name, pin) => {
  await plug('new card', 'not plugged in');
  await see('How does this card look?');
  await press('Skip');
  await see(`This card becomes ${name}.`);
  await type(`#pin-${name}`, pin);
  await press(`Make ${name} ready`);
  await see(`Touch ${name}.`);
  await touch();
  await see(`${name} is ready.`);
};
const nameAndPassphrase = async () => {
  await see('Name your root.');
  await type('#root-name', NAME);
  await press('Continue');
  await see('Choose one passphrase.');
  await type('#passphrase', PHRASE);
  await type('#passphrase-again', PHRASE);
  await press('Continue');
};
const chooseTwoPlaces = async (name) => {
  await see('Choose two places for files.');
  if (name) await shot(name);
  await press('Use these two places');
};
const yes = async (name) => {
  await see('Say yes to this plan.');
  await type('#yes-name', name);
  await press('Yes, start');
};

try {
  await send('Emulation.setDeviceMetricsOverride', { width: +width, height: +height, deviceScaleFactor: 1, mobile: +width < 600 });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('ritueel-mode', ${JSON.stringify(light)})` });
  await send('Page.navigate', { url: base });
  await see('What do you want to make?');

  // 1. On two new cards.
  await evalJs(`[...document.querySelectorAll('main a[href^="#/make/"]')].find((a) => a.textContent.includes('My own certificate root')).click()`);
  await see('This is what you will have.');
  await sleep(120);
  await has('You give it to every machine that must trust your root.', 'the result has the root certificate');
  await has('Here you can click through it.', 'a root without a GPG key says that it is not built yet');
  await hasNot('Which cards', 'no cards are offered while there are none');
  await shot('01-result-cards');
  await press('This is what I want');
  await see('This is what we will do.');
  await sleep(100);
  await shot('02-plan-cards');
  await press('Start');
  await see('Name your root.');
  await shot('03-name');
  await press('Continue');
  await has('Type a name.', 'an empty name is refused');
  expect(await focused('#root-name'), 'the focus is on the field with the problem');
  await type('#root-name', 'Example  Root!');
  await press('Continue');
  await has('Use letters, digits, single spaces and hyphens, at most 45.', 'a name with other signs is refused');
  await shot('04-name-error');
  await type('#root-name', NAME);
  await press('Continue');
  await see('Choose one passphrase.');
  await shot('05-passphrase');
  await type('#passphrase', PHRASE);
  await type('#passphrase-again', PHRASE);
  await press('Continue');
  await see('Plug in a new card.');
  await newCard('root-a', '123456');
  await see('Plug in a second new card.');
  await newCard('root-b', '654321');
  await chooseTwoPlaces('05b-places');
  await see('Say yes to this plan.');
  await shot('06-yes');
  await type('#yes-name', 'Person Example');
  await press('Yes, start');
  await has('Type the name as it is written here.', 'the yes wants the name of the root');
  await yes(NAME);
  await see('Make the two root keys.');
  await shot('07-keys-ready');
  await press('Begin');
  await see('Touch root-a.');
  await touch();
  await shot('08-keys-touch');
  await press('Let the touch time run out');
  await see('The touch came too late.');
  await press('Continue with root-a and root-b');
  await see('Touch root-a.');
  await plug('root-b', 'plugged in');
  await see('root-b was unplugged.');
  await press('Continue with root-a and root-b');
  await see('Plug in root-b.');
  await plug('root-b', 'not plugged in');
  await see('Make the two root keys.');
  await press('Begin');
  await see('Touch root-a.');
  for (let i = 0; i < 20; i++) await touch();
  await see('The two root keys are made.');
  await shot('09-keys-done');
  await see('Save the files that can end a key.');
  await shot('10-files');
  await press('Save the second copy');
  await see('Take your root certificate.');
  await shot('11-certificate');
  await press('Change');
  await see('Choose where to save your root certificate.');
  await press('SAFE-1USB stick');
  await press('Use this folder');
  await has('USB stick SAFE-1', 'the place of the certificate can be changed');
  await press('Save the file');
  await see('Your root certificate is saved.');
  await shot('12-certificate-saved');
  await see('Put the root cards away.');
  await press('Stop for now');
  await see('You are in part 4 of 4: Put away.');
  await shot('13-stopped');
  await type('#passphrase', PHRASE);
  await press('Continue');
  await see('Put the root cards away.');
  await click('main input[type=checkbox]');
  await shot('14-away');
  await press('Finish');
  await see('Three things are left.');
  await has('It must be another place than root-a.', 'the card that is not put away is left to do');
  await has('Install the root certificate on your machines', 'the machines are left to do');
  await shot('15-left');
  await press('It is there now');
  await press('Save a calendar file');
  await press('It is done');
  await see('Your root is made.');
  await has('Saved: ritueel-dates.ics', 'the first page says which file was saved');
  await has('Next: sign an intermediate.', 'the first page offers the next step');
  await shot('16-home-cards');
  await click('main a[href^="#/key/"]');
  await see('Your root keys.');
  await has('saved in USB stick SAFE-1', 'the page of the root says where the certificate is');
  await shot('17-sheet-cards');
  await press('Back to your keys');
  await see('Your root is made.');
  await press('Sign an intermediate');
  await see('This is what we will do.');
  await has('Your root signs a request of the service.', 'the plan of an intermediate is there (walk-sign.mjs goes on from it)');
  await shot('18-sign');
  await press('Cards');
  await see('Your cards.');
  await has('A root key of your certificate root.', 'a root card says what it holds');
  await shot('19-cards');
  await result('cards');
  await press('This is what I want');
  await sleep(100);
  await has('You have a certificate root already.', 'a second root is not started');

  // 2. On the two root cards of the GPG key.
  await jump('made');
  await see('Your keys are in order.');
  await result('cards');
  await has('It already holds your published main key.', 'the cards that exist are offered first');
  await has('This is built, and proven with test keys only.', 'a root on cards that exist says how far it is');
  await has('One PIN for all root keys on this card', 'the shared cards say that they have one PIN');
  await shot('20-result-pair');
  await click('input[name=cards][value=new]');
  await sleep(120);
  await has('root-c', 'two new cards are the other choice');
  await shot('21-result-pair-new');
  await click('input[name=cards][value=same]');
  await sleep(120);
  await press('This is what I want');
  await see('This is what we will do.');
  await sleep(100);
  await shot('22-plan-pair');
  await press('Start');
  await has('Type your passphrase.', 'the start asks for the passphrase');
  await type('#passphrase', PHRASE);
  await press('Start');
  await see('Name your root.');
  await type('#root-name', NAME);
  await press('Continue');
  await chooseTwoPlaces();
  await yes(NAME);
  await see('Plug in root-a and root-b.');
  await shot('23-pair-plug');
  await plug('root-a', 'not plugged in');
  await plug('root-b', 'not plugged in');
  await see('Make the two root keys.');
  await shot('24-pair-pins');
  await type('#pin-root-a', '1234');
  await type('#pin-root-b', '654321');
  await press('Begin');
  await has('The PIN of root-a', 'the question says which PIN of which card');
  await has('Too short. 6 to 8 characters: the card accepts no other length. No try is spent.', 'a short PIN says who wants another one');
  await type('#pin-root-a', '123456');
  await press('Begin');
  await see('Touch root-a.');
  await press('Do the touches of this step');
  await see('Save the files that can end a key.');
  await press('Save the second copy');
  await see('Take your root certificate.');
  await press('Save the file');
  await see('Put the root cards away.');
  await press('Finish');
  await see('Four things are left.');
  await has('The same cards as for your certificate root.', 'the GPG key says that it shares its cards');
  await has('The same cards as for your GPG key.', 'the root says that it shares its cards');
  await jump('root-both');
  await see('Your keys are in order.');
  await shot('25-home-both');

  // 3. In the cloud.
  await jump('start');
  await see('What do you want to make?');
  await result('cloud');
  await has('This is built, and was never run against the real cloud service.', 'a root in the cloud says how far it was tried');
  await shot('30-result-cloud');
  await press('This is what I want');
  await sleep(100);
  await shot('31-plan-cloud');
  await press('Start');
  // A root in AWS KMS has no passphrase of ritueel.
  await see('Name your root.');
  await type('#root-name', NAME);
  await press('Continue');
  await see('Say the account and the roles.');
  await press('Continue');
  await has('Type this.', 'an empty account is refused');
  expect(await focused('#aws-account'), 'the focus is on the field with the problem');
  const role = (name) => `arn:aws:iam::111122223333:role/ritueel-${name}`;
  for (const [field, words] of [['account', '111122223333'],['region', 'eu-central-1'], ['replicaRegion', 'eu-west-1'], ['adminRole', role('admin')], ['ceremonyRole', role('ceremony')], ['breakGlassRole', role('break-glass')], ['deletionRole', role('deletion')]]) await type(`#aws-${field}`, words);
  await shot('32-account');
  await press('Continue');
  await see('Sign in to AWS.');
  await press('Look at my sign-in');
  await has('Type the name of the profile.', 'a profile must be named');
  await type('#aws-profile-0', 'example-admin');
  await type('#aws-profile-1', 'example-ceremony');
  await shot('33-sign-in');
  await press('Look at my sign-in');
  await see('Is this the right account?');
  await shot('33-sessions');
  await press('Yes, go on');
  await chooseTwoPlaces('33b-places-cloud');
  await see('Make the root key.');
  await shot('33-make-yes');
  await type('#yes-name', NAME);
  await press('Make the key');
  await see('AWS makes your root key.');
  await shot('34-make-cloud');
  await see('Your root key is made.');
  await shot('35-made-cloud');
  await see('Save the files that can end a key.');
  await shot('36-files-cloud');
  await press('Save the second copy');
  await see('Take your root certificate.');
  await shot('37-certificate-cloud');
  await press('Save the file');
  await see('Put the USB sticks away.');
  await click('main input[type=checkbox]');
  await shot('38-away-cloud');
  await press('Finish');
  await see('Two things are left.');
  await press('Save a calendar file');
  await press('It is done');
  await see('Your root is made.');
  await shot('39-home-cloud');
  await click('main a[href^="#/key/"]');
  await see('Your root key.');
  await shot('40-sheet-cloud');

  // 4. In a locked file.
  await jump('start');
  await see('What do you want to make?');
  await result('file');
  await has('Whoever has a copy and its passphrase can act as your root.', 'a locked file says its risk');
  await shot('50-result-file');
  await press('This is what I want');
  await sleep(100);
  await hasNot('can be copied without a trace', 'the risk is said once');
  await shot('51-plan-file');
  await press('Start');
  await nameAndPassphrase();
  await yes(NAME);
  await see('ritueel makes your root key.');
  await shot('52-make-file');
  await see('Save your root key in two places.');
  await shot('53-files-file');
  await press('Save in both places');
  await see('Take your root certificate.');
  await press('Save the file');
  await see('Put the USB sticks away.');
  await press('Finish');
  await see('Two things are left.');
  await press('Save a calendar file');
  await press('It is done');
  await see('Your root is made.');
  await shot('54-home-file');

  // 5. A root card is lost: a new card, a new certificate file, and both cards away.
  await jump('root-cards');
  await see('Your root is in order.');
  await click('main a[href^="#/key/"]');
  await see('Your root keys.');
  await click('main a[href$="/lost"]');
  await see('This is what we will do.');
  await sleep(120);
  await shot('60-lost-plan');
  await type('#passphrase', PHRASE);
  await press('Start');
  await see('Plug in root-b.');
  await plug('root-b', 'not plugged in');
  await see('End your root key on root-a?');
  await shot('61-lost-end');
  await type('#pin-root-b', '654321');
  await type('#end-name', NAME);
  await press('End this key');
  await see('Touch root-b.');
  await press('Do the touches of this step');
  await see('Plug in a new card.');
  await newCard('root-c', '123456');
  await chooseTwoPlaces('61b-lost-places');
  await see('Make the keys of root-c.');
  await shot('62-lost-new-key');
  await press('Begin');
  await sleep(80);
  await press('Do the touches of this step');
  await see('Save the new files that can end a key.');
  await press('Save the second copy');
  await see('Take your new root certificate.');
  await shot('63-lost-certificate');
  await press('Save the file');
  await see('Put the root cards away.');
  await shot('64-lost-away');
  for (const nth of [1, 2]) await click(`main li:nth-child(${nth}) input[type=checkbox]`);
  await press('Finish');
  await see('One thing is left.');
  await has('Install the root certificate on your machines', 'the machines need the new file');
  await press('It is done');
  await see('Your root is in order.');
  await has('root-c', 'the new card stands beside the one that stayed');
  await shot('65-lost-home');
  const seen = JSON.parse(await evalJs('JSON.stringify(performance.getEntriesByType("resource").map((r) => r.name))'));
  expect(seen.length > 0 && seen.every((url) => url.startsWith(base)), `all ${seen.length} requests go to the server of the page`);
} catch (e) {
  expect(false, e.message);
}
for (const problem of problems) expect(false, problem);
await close();
console.log(failures.length ? `${failures.length} FAILED` : 'ALL PASS', width, height, light);
process.exitCode = failures.length ? 1 : 0;
