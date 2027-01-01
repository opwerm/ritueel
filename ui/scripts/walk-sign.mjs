// Walks through "Sign an intermediate" of "Try it" in headless Chrome: sluis with a root card, OpenBao with a root in the cloud,
// cert-manager with a root in a locked file; each request that ritueel refuses, files that are dropped, a fingerprint that is
// different, Home and the sheet afterwards, and a certificate that is renewed before its end. It fails on a wrong heading, a
// console error, a policy violation, a page that is wider than the window, a main button that is not in sight on a desktop, or
// a request to another host.
// usage: node scripts/walk-sign.mjs http://127.0.0.1:PORT/try/ [width height light|dark [folder for pictures]]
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
/** A button or a link by its words. `starts`: its words go on after these. */
async function press(words, starts = false) {
  const found = await evalJs(
    `(() => { const e = [...document.querySelectorAll('main button, main a, header button, header a, .bar button')].find((x) => { const t = x.textContent.trim(); return ${starts} ? t.startsWith(${JSON.stringify(words)}) : t === ${JSON.stringify(words)}; }); if (!e) return false; e.click(); return true; })()`,
  );
  if (!found) throw new Error(`no "${words}" on "${await heading()}"`);
  await sleep(40);
}
/** On the page that chooses: a request file in the made-up folder Downloads. */
async function take(file) {
  await see('Choose the request file.');
  await press('Downloads', true);
  await press(file, true);
  await press('Use this file');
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
const jump = (id) =>
  evalJs(`(() => { const s = document.querySelector('.bar select'); Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(s, ${JSON.stringify(id)}); s.dispatchEvent(new Event('change', { bubbles: true })); })()`);
/** Files that are dropped on the page, made up in the browser. */
const drop = async (...names) => {
  await evalJs(`(() => { const d = new DataTransfer(); for (const n of ${JSON.stringify(names)}) d.items.add(new File(['made up'], n)); for (const t of ['dragover', 'drop']) document.querySelector('main').dispatchEvent(new DragEvent(t, { dataTransfer: d, bubbles: true, cancelable: true })); })()`);
  await sleep(60);
};
/** The one main button of a page. */
const go = () => click('main .MuiButton-contained.MuiButton-colorPrimary');
const PHRASE = 'made up words only here';
const NAME = 'Example Lab Root';
/** From the root on "Your keys" to the first step. */
const start = async () => {
  await evalJs(`location.hash = '#/sign/me/root'`);
  await see('This is what we will do.');
  await sleep(100);
  await type('#passphrase', PHRASE);
  await press('Start');
  await see('Get the request file.');
};
const yes = async (shotName) => {
  await see('Say yes to this plan.');
  if (shotName) await shot(shotName);
  await type('#yes-name', NAME);
  await press('Yes, start');
};
const limits = async (names, use) => {
  await type('#sign-names', names);
  if (use) await click(`input[name=sign-use][value=${use}]`);
  await press('Continue');
};
/** The sheet of a service, from "Your keys". */
const sheet = async (service) => {
  await evalJs(`location.hash = '#/key/me/service-${service}'`);
  await sleep(200);
};

try {
  await send('Emulation.setDeviceMetricsOverride', { width: +width, height: +height, deviceScaleFactor: 1, mobile: +width < 600 });
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `localStorage.setItem('ritueel-mode', ${JSON.stringify(light)})` });
  await send('Page.navigate', { url: base });
  await see('What do you want to make?');

  // 1. sluis, with a root card.
  await jump('root-cards');
  await see('Your root is in order.');
  await click('main a[href^="#/key/"]');
  await see('Your root keys.');
  await press('Sign an intermediate', true);
  await see('This is what we will do.');
  await has('This is built, and proven with test keys only. Here you can click through it.', 'the plan says what is built');
  await has('You need root-a and its PIN. 2 touches.', 'the plan says what the root needs');
  await shot('01-plan');
  await type('#passphrase', PHRASE);
  await press('Start');
  await see('Get the request file.');
  await has('sluisNot tried yet', 'sluis says that it is not tried');
  await shot('02-program');
  await press('sluis', true);
  await see('Get the request files from sluis.');
  await shot('03-get-sluis');
  await press('Save these steps as a file');
  await has('Saved: sign-an-intermediate-sluis.txt, in your folder Documents.', 'the steps are saved as a file');
  await press('Another program');
  await see('Get the request file.');
  await press('sluis', true);
  await go();
  await see('Open the request of the service.');
  await shot('04-open');
  await press('Choose the request file');
  await take('example-mail-x509-intermediate.csr.pem');
  await see('Is this the right service?');
  await has('in a cloud key service', 'the page says where the key of the service lives');
  await shot('05-request');
  await drop('example-shop-x509-intermediate.csr.pem');
  await see('The proof is missing.');
  await has('Nothing is signed.', 'a request of sluis without its proof is refused');
  await shot('06-no-proof');
  await drop('example-files-x509-intermediate.csr.pem', 'example-files-x509-intermediate.proof.json');
  await see('ritueel cannot read this file.');
  await shot('07-damaged');
  await drop('example-mail-x509-intermediate.csr.pem', 'example-web-x509-intermediate.csr.pem');
  await see('Open one request at a time.');
  await drop('example-secrets.csr.pem');
  await see('This is from another program.');
  await shot('08-other-program');
  await drop('example-build-x509-intermediate.csr.pem', 'example-build-x509-intermediate.proof.json');
  await see('Is this the right service?');
  await has('a file can be copied without a trace', 'a key in a locked file is said, with its risk');
  await shot('09-allow-file');
  await drop('example-mail-x509-intermediate.csr.pem', 'example-mail-x509-intermediate.proof.json');
  await see('Is this the right service?');
  await press('Yes, compare its fingerprint');
  await see('Compare the fingerprint.');
  await shot('10-compare');
  await press('It is the same');
  await yes('11-yes');
  await see('Plug in root-a.');
  await plug('root-a', 'not plugged in');
  await see('Sign the certificate of example-mail.');
  await type('#pin-root-a', '123456');
  await shot('12-touch-ready');
  await press('Begin');
  await see('Touch root-a.');
  await shot('13-touch');
  await press('Let the touch time run out');
  await see('The touch came too late.');
  await press('Continue with root-a');
  await see('Touch root-a.');
  await press('Do the touches of this step');
  await see('Save the answer.');
  await has('example-mail-x509-intermediate.result.json', 'the answer for sluis has two files');
  await shot('14-answer');
  await press('Stop for now');
  await see('You are in part 4 of 5: Answer.');
  await type('#passphrase', PHRASE);
  await press('Continue');
  await see('Save the answer.');
  await press('Change');
  await see('Choose where to save the answer.');
  await press('SAFE-1USB stick');
  await press('Use this folder');
  await has('USB stick SAFE-1', 'the place of the answer can be changed');
  await press('Save the files');
  await see('The answer files are saved.');
  await see('Install the answer in sluis.');
  await shot('15-install');
  await press('Go on');
  await see('Put root-a back in its place.');
  await has('It must not stay near root-b.', 'the card goes back to its own place');
  await shot('16-back');
  await press('It is back in its place');
  await see('Your root is in order.');
  await has('Intermediate of example-mail', 'Home shows the intermediate');
  await has('Its certificate is valid until 29 Jan 2028.', 'Home shows its end');
  await shot('17-home');
  await sheet('example-mail');
  await has('Renew its certificate', 'the sheet of the service offers a renewal');
  await shot('18-sheet');

  // 2. OpenBao, with a root in the cloud.
  await jump('root-cloud');
  await see('Your root is in order.');
  await evalJs(`location.hash = '#/sign/me/root'`);
  await see('This is what we will do.');
  await has('This is built, and was never run against the real cloud service. Here you can click through it.', 'the plan says how far a root in the cloud was tried');
  await start();
  await press('OpenBao', true);
  await see('Get the request file from OpenBao.');
  await has('Tried with OpenBao 2.7.3', 'the steps say with which version they were tried');
  await has('Nothing is copied here.', 'no button copies a command');
  await shot('20-get-openbao');
  await go();
  await see('Open the request of the service.');
  await press('Choose the request file');
  await take('example-secrets.csr.pem');
  await see('Is this the right request?');
  await has('ritueel cannot check where this key lives.', 'a plain request says what ritueel cannot check');
  await shot('21-plain');
  await press('Open another file');
  await take('example-legacy.csr.pem');
  await see('ritueel cannot sign this request.');
  await has('RSA, 2048 bits', 'another key type is refused, and named');
  await shot('22-key-type');
  await press('Open another file');
  await take('example-notes.csr.pem');
  await see('ritueel cannot read this file.');
  await press('Open another file');
  await take('example-secrets.csr.pem');
  await see('Is this the right request?');
  await press('Yes, set its limits');
  await see('Set the limits of example-secrets.');
  await shot('23-limits');
  await press('Continue');
  await has('Type one name or more, like secrets.example.org.', 'no name is refused');
  expect(await focused('#sign-names'), 'the focus is on the field with the problem');
  await limits('10.0.0.1');
  await has('Type names here, not IP addresses.', 'an IP address is refused');
  await shot('24-limits-address');
  await limits('secrets example');
  await has('letters, digits, hyphens and dots', 'a name with other signs is refused');
  await limits('secrets.example.org');
  await has('Choose what it signs certificates for.', 'the use must be chosen');
  await limits('secrets.example.org, vault.example.org', 'servers');
  await see('Compare the fingerprint.');
  await has('Its certificate will be for secrets.example.org and vault.example.org, for servers.', 'the limits are said once more');
  await shot('25-compare-plain');
  await press('It is the same');
  await see('Sign in to AWS.');
  await type('#aws-profile-0', 'example-ceremony');
  await press('Look at my sign-in');
  await see('Is this the right account?');
  await shot('27-account');
  await press('Yes, go on');
  await see('Sign the certificate.');
  await has('This signature cannot be taken back.', 'the page before the signature says what it does');
  await type('#yes-name', NAME);
  await press('Sign');
  await see('Your root signs in AWS KMS.');
  await shot('28-cloud-signs');
  await see('Save the answer.');
  await hasNot('result.json', 'the answer to a plain request is the certificate alone');
  await shot('29-answer-plain');
  await press('Save the file');
  await see('Install the answer in OpenBao.');
  await has('example-secrets.cert.pem', 'the command names the saved file');
  await shot('30-install-openbao');
  await press('Finish');
  await see('Your root is in order.');
  await has('Its key is in OpenBao. ritueel cannot check where this key lives.', 'Home says what ritueel cannot check');
  await shot('31-home-openbao');
  await sheet('example-secrets');
  await has('secrets.example.org and vault.example.org, for servers', 'the sheet shows the limits');
  await shot('32-sheet-openbao');

  // 3. cert-manager, with a root in a locked file.
  await jump('root-file');
  await see('Your root is in order.');
  await start();
  await press('cert-manager', true);
  await see('Get the request file from cert-manager.');
  await shot('40-get-cert-manager');
  await go();
  await press('Choose the request file');
  await take('example-cluster.csr.pem');
  await see('Is this the right request?');
  await press('Yes, set its limits');
  await see('Set the limits of example-cluster.');
  await limits('cluster.example.org', 'servers');
  await has('The request itself asks for servers and clients. You chose servers.', 'limits that differ from the request are refused');
  await shot('41-limits-differ');
  await type('#sign-ranges', '192.0.2.7/24');
  await press('Continue');
  await has('Type 192.0.2.0/24, the first address of that range.', 'a range that starts in its middle gets one sentence');
  expect(await focused('#sign-ranges'), 'the focus is on the range');
  await shot('41-limits-range');
  await type('#sign-ranges', '192.0.2.0/24');
  await limits('cluster.example.org', 'both');
  await see('Compare the fingerprint.');
  await has('for cluster.example.org and the addresses 192.0.2.0/24, for servers and clients.', 'the range is said once more');
  await press('It is the same');
  await yes();
  await see('Open the locked file of your root.');
  await shot('42-unlock');
  await type('#passphrase', PHRASE);
  await press('Open it, and sign');
  await see('Your root signs the certificate.');
  await see('Save the answer.');
  await press('Save the file');
  await see('Install the answer in cert-manager.');
  await shot('43-install-cert-manager');
  await press('Finish');
  await see('Your root is in order.');
  await has('Intermediate of example-cluster', 'Home shows the intermediate of the third program');
  await shot('44-home-cert-manager');

  // 4. The fingerprint is different: nothing is signed.
  await jump('sign-compare');
  await see('Compare the fingerprint.');
  await press('It is different');
  await see('The fingerprints differ. Nothing is signed.');
  await shot('50-differs');
  await press('End this plan');
  await see('Your root is in order.');
  await hasNot('Intermediate of', 'nothing is signed after a different fingerprint');

  // 5. A certificate that ends soon is renewed.
  await jump('sign-services');
  await see('One thing is left.');
  await has('Its certificate ends soon, on 23 Jan 2027.', 'Home says that a certificate ends soon');
  await has('The certificate of example-mail ends soon, on 23 Jan 2027.', 'a certificate that ends soon is left to do');
  await shot('60-home-soon');
  await sheet('example-mail');
  await shot('61-sheet-soon');
  await press('Renew its certificate', true);
  await see('This is what we will do.');
  await shot('62-plan-renew');
  await type('#passphrase', PHRASE);
  await press('Start');
  await see('Get a new request from example-mail.');
  await shot('63-get-renew');
  await go();
  await see('Open the new request of example-mail.');
  await press('Choose the request file');
  await take('example-mail-x509-intermediate.csr.pem');
  await see('Is this the right service?');
  await has('the same key as before', 'a renewal keeps the key of the service');
  await shot('64-request-renew');
  await press('Open another file');
  await take('example-build-x509-intermediate.csr.pem');
  await see('This is another service.');
  await shot('65-other-service');
  await drop('example-mail-x509-intermediate.csr.pem', 'example-mail-x509-intermediate.proof.json');
  await see('Is this the right service?');
  await press('Yes, compare its fingerprint');
  await press('It is the same');
  await yes();
  await see('Plug in root-a.');
  await plug('root-a', 'not plugged in');
  await type('#pin-root-a', '123456');
  await press('Begin');
  await see('Touch root-a.');
  await press('Do the touches of this step');
  await see('Save the answer.');
  await press('Save the files');
  await see('Install the answer in sluis.');
  await go();
  await see('Put root-a back in its place.');
  await go();
  await see('Your root is in order.');
  await has('Its certificate is valid until 29 Jan 2028.', 'the service has its new end');
  await hasNot('ends soon, on', 'no certificate ends soon any more');
  await shot('66-home-renewed');

  const seen = JSON.parse(await evalJs('JSON.stringify(performance.getEntriesByType("resource").map((r) => r.name))'));
  expect(seen.length > 0 && seen.every((url) => url.startsWith(base)), `all ${seen.length} requests go to the server of the page`);
} catch (e) {
  expect(false, e.message);
}
for (const problem of problems) expect(false, problem);
await close();
console.log(failures.length ? `${failures.length} FAILED` : 'ALL PASS', width, height, light);
process.exitCode = failures.length ? 1 : 0;
