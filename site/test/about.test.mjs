// Each page of the built site leads to the page About (in the header) and to tsarev.id (in the
// footer). Run by check-built.sh on the build; here the rule itself is tested on small pages.
import test from 'node:test';
import assert from 'node:assert/strict';
import { aboutProblems } from '../lib/about.mjs';

const header = '<header class="header"><a class="about-link" href="/about/">About</a></header>';
const line = '<p class="maintained-by">Maintained by Oleg Tsarev · <a href="https://tsarev.id">tsarev.id</a></p>';
const footer = `<footer class="sl-flex">${line}</footer>`;

test('a page with both links has no problem', () => {
  assert.deepEqual(aboutProblems(`${header}<main>x</main>${footer}`), []);
});
test('the current page may carry aria-current', () => {
  assert.deepEqual(aboutProblems(`${header.replace('">About', '" aria-current="page">About')}${footer}`), []);
});
test('a page without the header link, or with it only outside the header, is named', () => {
  assert.equal(aboutProblems(footer).length, 1);
  assert.equal(aboutProblems(`<header></header><a class="about-link" href="/about/">About</a>${footer}`).length, 1);
});
test('a page without the footer line, with it outside the footer, or with another address in it, is named', () => {
  assert.equal(aboutProblems(header).length, 1);
  assert.equal(aboutProblems(header + line).length, 1);
  assert.equal(aboutProblems(header + footer.replace('https://tsarev.id', 'https://example.com')).length, 1);
});
