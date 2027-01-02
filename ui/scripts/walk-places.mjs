// Walks through the keys that live in no card, and through the GPG key for software, in "Try it" and headless Chrome: an own
// GPG key in the cloud with a signing key in the cloud, an own GPG key in a locked file, and a software key with its main key
// and its signing key in different places. Each goal goes through to its end. It fails on a wrong heading, a missing
// sentence, a console error, a policy violation, a page that is wider than the window, a main button that a desktop does not
// show, a request to another host, or a stored value.
// usage: node scripts/walk-places.mjs http://127.0.0.1:PORT/try/ [width height light|dark [folder for pictures]]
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
    await sleep(40);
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
  if (!(await evalJs(`(() => { const e = ${q(selector)}; if (!e) return false; Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, ${JSON.stringify(words)}); e.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`)))
    throw new Error(`no field ${selector} on "${await heading()}"`);
}
const shot = async (name, still = 450) => {
  await sleep(still);
  const wide = await evalJs('document.documentElement.scrollWidth - document.documentElement.clientWidth');
  if (wide > 0) expect(false, `${name}: ${wide} px wider than the window`);
  for (const button of await astray(evalJs)) expect(false, `${name}: ${button}`);
  if (+width >= 1000) {
    // On a desktop the button that goes on is in sight without scrolling.
    const below = await evalJs(`(() => { const e = document.querySelector('main .MuiButton-contained.MuiButton-colorPrimary'); return e ? Math.round(e.getBoundingClientRect().bottom - innerHeight) : 0; })()`);
    if (below > 0) expect(false, `${name}: the main button is ${below} px below the window`);
  }
  if (!folder) return;
  const { data } = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(folder, `${name}.png`), Buffer.from(data, 'base64'));
};
const has = async (words, what) => expect((await evalJs('document.querySelector("main").innerText')).replace(/\s+/g, ' ').includes(words), what);
const hasNot = async (words, what) => expect(!(await evalJs('document.querySelector("main").innerText')).replace(/\s+/g, ' ').includes(words), what);
const focused = (selector) => evalJs(`document.activeElement === ${q(selector)}`);
const plug = (name, state) => click(`.plugbtn[aria-label^="${name}, ${state}"]`);
const touch = () => evalJs(`document.querySelector('.is-wait').closest('.lane-art').querySelector('.touchbtn').click()`);
const jump = (id) =>
  evalJs(`(() => { const s = document.querySelector('.bar select'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(s, ${JSON.stringify(id)}); s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
const PHRASE = 'made up words only here';

/** From the first page to "This is what you will have." of the goal at this place in the list. */
async function first(nth) {
  await jump('start');
  await see('What do you want to make?');
  await click(`main a[href^="#/make/"]:nth-of-type(${nth})`);
  await see('This is what you will have.');
}
const pick = async (name, value) => {
  await click(`input[name=${name}][value=${value}]`);
  await sleep(80);
};
/** The question about an old key has no answer set. A page that asks it gets one. */
async function sayOld() {
  await evalJs(`document.querySelector('input[name=old][value=yes]')?.click()`);
  await sleep(100);
}
async function plan(name) {
  await sayOld();
  await press('This is what I want');
  await see('This is what we will do.');
  await sleep(80);
  await shot(name);
  await press('Start');
}
async function passphrase() {
  await see('Choose one passphrase.');
  await type('#passphrase', PHRASE);
  await type('#passphrase-again', PHRASE);
  await press('Continue');
}
async function chooseTwoPlaces() {
  await see('Choose two places for files.');
  await press('Use these two places');
}
async function yes(name) {
  await see('Say yes to this plan.');
  await type('#yes-name', name);
  await press('Yes, start');
}
async function newCard(nth, name, pin) {
  await see(`Plug in ${nth} new card.`);
  await plug('new card', 'not plugged in');
  await see('How does this card look?');
  await press('Skip');
  await see(`This card becomes ${name}.`);
  await type(`#pin-${name}`, pin);
  await press(`Make ${name} ready`);
  await see(`Touch ${name}.`);
  await touch();
}
/** From the keyring file to the end of the goal of a software key on cards: ritueel publishes nothing of it. */
async function keyringToEnd(use, away) {
  await see('Save the file that checks your releases.');
  await press('Save the file');
  await see('Your keyring file is saved.');
  await has('What to publish, and where', 'the person is told what to publish');
  await shot('sw-cards-keyring-saved');
  await press('Continue');
  await see(use);
  await press('Continue');
  await see(away);
  await press('Finish');
  await sleep(300);
  await has('Put the day of the yearly renewal in your calendar', 'the goal goes through to its end');
  await hasNot('Publish your public key', 'there is nothing to publish from here');
}
/** From Publish to the end of the goal. walk-publish.mjs looks at the Publish page itself. */
async function toEnd(use, away) {
  await see('Publish your new keys?');
  await click('main input[name=yes]');
  await press('Publish');
  await see('Your keys are published.');
  await press('Go on');
  if (use) {
    await see(use);
    await press('Continue');
  }
  // A GPG key with a day-to-day card: "Use it on this computer" comes before the cards are put away.
  await sleep(300);
  if ((await heading()) === 'Use day-a on this computer.') await press('Done');
  await see(away);
  await press('Finish');
  await sleep(300);
  await has('Your public key is published. See where others find it.', 'the goal goes through to its end');
}

try {
  await send('Emulation.setDeviceMetricsOverride', { width: +width, height: +height, deviceScaleFactor: 1, mobile: +width < 600 });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('ritueel-mode', ${JSON.stringify(light)})` });
  await send('Page.navigate', { url: base });
  await see('What do you want to make?');

  /* ---- an own GPG key in the cloud, with a signing key in the cloud ---- */
  await first(1);
  await pick('place', 'cloud');
  await has('Keys in a cloud key service are not built yet.', 'the page says what is not built');
  await shot('k-cloud-01-result');
  await click('main input[type=checkbox]');
  await sleep(80);
  await has('A signing key in a cloud key service. It signs only: login and mail stay on your card.', 'the signing key is in the result');
  await shot('k-cloud-01b-result-signing');
  await plan('k-cloud-02-plan');
  await see('Open your old key.');
  await type('#old-passphrase', PHRASE);
  await press('Open the old key');
  await passphrase();
  await see('Is this the right cloud account?');
  expect(await focused('h1'), 'the focus is on the heading of the new step');
  await shot('k-cloud-05-account');
  await press('Show another account');
  await has('Use it only if nothing else runs in it. ritueel cannot see that.', 'another account has a note');
  await shot('k-cloud-06-other-account');
  await press('Show another account');
  await has('example-keys', 'the first account comes back');
  await press('Yes, go on');
  await chooseTwoPlaces();
  await yes('Person Example');
  await see('The cloud service makes your main key.');
  await shot('k-cloud-07-making');
  await press('Stop for now');
  await see('You are in part 2 of 6: Main key.');
  await shot('k-cloud-07b-stopped');
  await type('#passphrase', PHRASE);
  await press('Continue');
  await see('The cloud service makes your main key.');
  await see('Your main key is made.');
  await shot('k-cloud-08-made');
  await see('Save the files that can end a key.');
  await shot('k-cloud-09-files');
  await press('Save the second copy');
  await newCard('a', 'day-a', 'letters are fine here');
  await see('Make the keys of day-a.');
  await has('signs in the cloud, no touch needed', 'the main key stands beside the card');
  await shot('k-cloud-10-day-ready');
  await press('Begin');
  await see('Touch day-a.');
  await shot('k-cloud-11-day-touch');
  await press('Let the touch time run out');
  await see('The touch came too late.');
  await press('Continue with day-a');
  await see('Touch day-a.');
  for (let i = 0; i < 4; i++) await touch();
  await see('day-a can now sign, log in and open mail.');
  await see('Is this the right account for sign-a?');
  await has('ritueel does not read the rules of a role.', 'the person checks the rules, not ritueel');
  await shot('k-cloud-12-account-sign-a');
  await press('Yes, go on');
  await see('The cloud service makes sign-a.');
  await see('sign-a is made.');
  await see('Your main key signs for sign-a.');
  await see('Your main key has signed for sign-a.');
  await toEnd('Use sign-a in your workflow.', 'Put the USB sticks away.');
  await jump('cloud-made');
  await see('One thing is left.');
  await has('Old GPG key', 'the key from before ritueel is valid until the person ends it');
  await shot('k-cloud-17-home');
  await evalJs(`location.hash = '#/make/root'`);
  await see('This is what you will have.');
  await pick('place', 'cloud');
  await has('cloud-b', 'a root beside a GPG key in the cloud has a name of its own');
  await evalJs(`location.hash = '#/keys'`);

  /* ---- an own GPG key in a locked file ---- */
  await first(1);
  await pick('place', 'file');
  await has('A file can be copied without a trace.', 'a locked file says its risk');
  await shot('k-file-01-result');
  await plan('k-file-02-plan');
  await see('Open your old key.');
  await has('It stays your main key.', 'the old key becomes the main key');
  await type('#old-passphrase', PHRASE);
  await press('Open the old key');
  await passphrase();
  await yes('Person Example');
  await see('ritueel locks your main key.');
  await shot('k-file-05-making');
  await press('Stop for now');
  await see('You are in part 2 of 5: Main key.');
  await type('#passphrase', PHRASE);
  await press('Continue');
  await see('ritueel locks your main key.');
  await has('ritueel does not keep the passphrase of your old key.', 'after a stop the old key is asked for again');
  await shot('k-file-05b-old-key-again');
  await press('Begin');
  await has('Type the passphrase.', 'an empty old passphrase is refused');
  await type('#old-passphrase', PHRASE);
  await press('Begin');
  await see('Your main key is locked.');
  await shot('k-file-06-made');
  await see('Save your main key in two places.');
  await shot('k-file-07-files');
  await press('Save in both places');
  await newCard('a', 'day-a', '654321');
  await see('Make the keys of day-a.');
  await shot('k-file-08-day-ready');
  await press('Begin');
  await see('Touch day-a.');
  await shot('k-file-09-day-touch');
  await press('Do the touches of this step');
  await toEnd('', 'Put the USB sticks away.');
  await jump('file-made');
  await see('Your keys are in order.');
  await shot('k-file-14-home');

  /* ---- software: main key on two cards, signing key in the cloud ---- */
  await first(3);
  await has('root-b', 'a software key has two root cards');
  await shot('sw-cards-cloud-02-result-default');
  await plan('sw-cards-cloud-03-plan');
  await see('Name your project.');
  await shot('sw-cards-cloud-04-project');
  await press('Continue');
  await has('Type the name of the project.', 'a project needs a name');
  await has('Type an address, like releases@example.org.', 'a project needs an address');
  expect(await focused('#project'), 'the focus is on the first field with a problem');
  await shot('sw-cards-cloud-05-project-empty');
  await type('#project', 'Example Tool');
  await type('#release-address', 'not an address');
  await press('Continue');
  await hasNot('Type the name of the project.', 'the right name has no error any more');
  expect(await focused('#release-address'), 'the focus is on the address when only the address is wrong');
  await type('#release-address', 'releases@example.org');
  await press('Continue');
  await passphrase();
  await newCard('a', 'root-a', '123456');
  await newCard('a second', 'root-b', '654321');
  await chooseTwoPlaces();
  await yes('Example Tool');
  await see('Make the two main keys.');
  await press('Begin');
  await see('Touch root-a.');
  await press('Do the touches of this step');
  await see('Save the files that can end a key.');
  await press('Save the second copy');
  await see('Say where your signing key lives.');
  await shot('sw-cards-cloud-06-aws-settings');
  await type('#aws-account', '111122223333');
  await type('#aws-region', 'eu-central-1');
  await type('#aws-adminRole', 'arn:aws:iam::111122223333:role/ritueel-admin');
  await type('#aws-signingRole', 'arn:aws:iam::111122223333:role/ritueel-signing');
  await type('#aws-deletionRole', 'arn:aws:iam::111122223333:role/ritueel-deletion');
  await press('Continue');
  await see('Sign in to AWS.');
  await type('#aws-profile-0', 'example-admin');
  await shot('sw-cards-cloud-07-aws-sign-in');
  await press('Look at my sign-in');
  await see('Is this the right account?');
  await press('Yes, go on');
  await see('Make the signing key in AWS KMS.');
  await has('What happens when you say yes', 'the page says what is made before the yes');
  await has('USD 1 a month', 'the page says the price');
  await shot('sw-cards-cloud-08a-signing-key-yes');
  await type('#yes-name', 'Example Tool');
  await press('Begin');
  await see('Touch root-a.');
  await shot('sw-cards-cloud-08-signing-key-touch');
  await touch();
  await keyringToEnd('Use sign-a in your release.', 'Put the root cards away.');
  await jump('software-use');
  await see('Use sign-a in your release.');
  await shot('sw-cards-cloud-11-use');
  await press('Continue');
  await see('Put the root cards away.');
  await jump('software-made');
  await see('Your keys are in order.');
  await shot('sw-cards-cloud-13-home');
  await press('Cards');
  await see('Your cards.');
  await has('Your published main key of “Example Tool”.', 'a card says which key it holds');
  await shot('sw-cards-cloud-13b-cards');
  await press('Keys');

  /* ---- software: both keys in the cloud, in two accounts or in one ---- */
  await first(3);
  await pick('place', 'cloud');
  await shot('sw-cloud-cloud-03-result-two-accounts');
  await click('main input[type=checkbox]');
  await sleep(80);
  await has('ritueel recommends two accounts', 'one account for both keys has a note');
  await shot('sw-cloud-cloud-04-result');
  await plan('sw-cloud-cloud-05-plan');
  await see('Name your project.');
  await type('#project', 'Example Tool');
  await type('#release-address', 'releases@example.org');
  await press('Continue');
  await passphrase();
  await see('Is this the right cloud account?');
  await press('Yes, go on');
  await chooseTwoPlaces();
  await yes('Example Tool');
  await see('The cloud service makes your main key.');
  await shot('sw-cloud-cloud-08-main-making');
  await see('Save the files that can end a key.');
  await press('Save the second copy');
  await see('Is this the right account for sign-a?');
  await has('the account of your main key', 'the shared account is named');
  await shot('sw-cloud-cloud-09-account-sign-a');
  await press('Yes, go on');
  await see('The cloud service makes sign-a.');
  await shot('sw-cloud-cloud-10-making-sign-a');
  await see('Your main key signs for sign-a.');
  await shot('sw-cloud-cloud-11-main-signs');
  await see('Your main key has signed for sign-a.');
  await shot('sw-cloud-cloud-11b-main-has-signed');
  await toEnd('Use sign-a in your release.', 'Put the USB sticks away.');

  /* ---- software: main key in a locked file, signing key on a card ---- */
  await first(3);
  await pick('place', 'file');
  await pick('sign-place', 'cards');
  await shot('sw-file-card-01-result');
  await plan('sw-file-card-02-plan');
  await see('Name your project.');
  await type('#project', 'Example Tool');
  await type('#release-address', 'releases@example.org');
  await press('Continue');
  await passphrase();
  await yes('Example Tool');
  await see('ritueel makes your main key.');
  await see('Save your main key in two places.');
  await press('Save in both places');
  await newCard('a', 'sign-a', 'letters are fine here');
  await see('Make the signing key of sign-a.');
  await shot('sw-file-card-08-sign-ready');
  await plug('sign-a', 'plugged in');
  await see('Plug in sign-a.');
  await has('Then sign-a gets its signing key.', 'a missing card says what comes next');
  await plug('sign-a', 'not plugged in');
  await press('Begin');
  await see('Touch sign-a.');
  await shot('sw-file-card-09-sign-touch');
  await touch();
  await touch();
  await see('sign-a can now sign. It cannot log in or open mail.');
  await toEnd('Use sign-a in your release.', 'Put the USB sticks away.');

  /* ---- software: both keys in a locked file, and a signing card beside root cards ---- */
  await first(3);
  await pick('place', 'file');
  await pick('sign-place', 'file');
  await has('which can be copied', 'a signing key in a file says that it can be copied');
  await shot('sw-file-file-01-result');
  await jump('software-card');
  await see('Make the signing key of sign-a.');
  await has('4 touches: sign-a makes its key, and your main key signs for it.', 'a signing card and root-a take turns');
  await shot('sw-cards-card-01-sign-ready');

  /* ---- a software key on the cards of the GPG key ---- */
  await jump('both-made');
  await see('One thing is left.');
  await shot('sw-personal-01-home-both');
  await jump('made');
  await see('Your keys are in order.');
  // Two ways are not there yet, the company root and software: one row, and a page that asks which.
  await click('main a[href="#/goal/make"]');
  await see('Which one?');
  await click('main a[href="#/make/software"]');
  await see('This is what you will have.');
  await has('root-c', 'two new root cards take the new key');
  await hasNot('Use root-a and root-b', 'the cards of the GPG key are not offered');
  await shot('sw-personal-02-result-new-cards');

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
