import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve, sep } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { RECORDS_DIR, excludeFromLinkCheck } from '../lib/link-check.mjs';

// A made-up repository root; nothing below it is read or written.
const ROOT = resolve(sep, 'made-up', 'repo');
const RECORDS = join(ROOT, 'docs', 'decisions');

const PUBLISHED_COPY = join(ROOT, 'site', 'src', 'content', 'docs', 'learn', 'what-is-a-root.md');
const PUBLISHED_SOURCE = join(ROOT, 'docs', 'learn', 'what-is-a-root.md');
const PAGES = [PUBLISHED_COPY, PUBLISHED_SOURCE];

// The default records folder is the real one; these tests only use it when they say so.
const skip = (file, link, recordsDir = RECORDS) => excludeFromLinkCheck({ file, link }, recordsDir);

test('a broken link in a published page still reaches the validator', () => {
  const links = [
    '/no-such-page/',
    'other.md',
    '../guides/x.md',
    '/learn/#nothing',
    '/decisions/0001-what-ritueel-is/',
    '../decisions/0001-what-ritueel-is.md',
  ];
  for (const file of PAGES) {
    for (const link of links) {
      assert.equal(skip(file, link), false, `${file} ${link}`);
    }
  }
});

test('the same links reach the validator with the real records folder', () => {
  assert.equal(excludeFromLinkCheck({ file: PUBLISHED_COPY, link: '/no-such-page/' }), false);
  assert.equal(excludeFromLinkCheck({ file: PUBLISHED_SOURCE, link: '../decisions/0001-what-ritueel-is.md' }), false);
});

test('the five skips still hold from a page that is not a record', () => {
  const skipped = ['/', '/status/', '/status/#pki', '/try/', '/try/index.html', '/try/assets/app.js'];
  for (const file of PAGES) {
    for (const link of skipped) {
      assert.equal(skip(file, link), true, `${file} ${link}`);
    }
  }
});

test('a query string does not change a skip', () => {
  for (const link of ['/status/?x=1', '/try/?a=b', '/?x=1']) {
    assert.equal(skip(PUBLISHED_COPY, link), true, link);
  }
});

test('near misses of the skips are still checked', () => {
  const checked = ['/status', '/status/x/', '/statusx/', '/try', '/tryx/', '/demo/', '//', '/learn/', 'status/', '#top', ''];
  for (const file of PAGES) {
    for (const link of checked) {
      assert.equal(skip(file, link), false, `${file} "${link}"`);
    }
  }
});

test('a near miss with a query string is still checked', () => {
  for (const link of ['/status?x=1', '/try?a=b', '/learn/?x=/status/']) {
    assert.equal(skip(PUBLISHED_COPY, link), false, link);
  }
});

test('every link written inside a record is skipped', () => {
  const file = join(RECORDS, '0001-what-ritueel-is.md');
  for (const link of ['other.md', '../guides/x.md', '/no-such-page/', '/learn/#nothing', '/status/', '']) {
    assert.equal(skip(file, link), true, `"${link}"`);
  }
});

test('a record is skipped even when its link is not a string', () => {
  assert.equal(skip(join(RECORDS, '0001-what-ritueel-is.md'), undefined), true);
});

test('a folder whose name only starts like the records folder is not a record place', () => {
  assert.equal(skip(join(ROOT, 'docs', 'decisions-old', 'x.md'), 'other.md'), false);
});

test('the records folder path itself, without a file, is not a record', () => {
  assert.equal(skip(RECORDS, 'other.md'), false);
});

test('a file in docs/ beside the records folder is not a record', () => {
  assert.equal(skip(join(ROOT, 'docs', 'x.md'), 'other.md'), false);
});

test('a file in a folder nested inside the records folder is a record place and is skipped', () => {
  assert.equal(skip(join(RECORDS, 'nested', 'deeper', 'x.md'), 'other.md'), true);
});

test('a file path that is written with dots is resolved before it is compared', () => {
  assert.equal(skip(join(RECORDS, '..', 'learn', 'x.md'), 'other.md'), false);
  assert.equal(skip(join(ROOT, 'docs', 'learn', '..', 'decisions', 'x.md'), 'other.md'), true);
});

test('a records folder that is passed in decides, not the real one', () => {
  const other = join(ROOT, 'elsewhere', 'records');
  assert.equal(skip(join(other, 'x.md'), 'other.md', other), true);
  assert.equal(skip(join(RECORDS, 'x.md'), 'other.md', other), false);
});

test('odd input does not throw and is not skipped', () => {
  assert.equal(excludeFromLinkCheck(), false);
  assert.equal(excludeFromLinkCheck({}), false);
  assert.equal(excludeFromLinkCheck({ file: 42, link: 'other.md' }, RECORDS), false);
  assert.equal(excludeFromLinkCheck({ file: null, link: 'other.md' }, RECORDS), false);
  assert.equal(excludeFromLinkCheck({ file: '', link: 'other.md' }, RECORDS), false);
  for (const link of [42, null, undefined, {}, ['/status/']]) {
    assert.equal(excludeFromLinkCheck({ file: PUBLISHED_COPY, link }, RECORDS), false);
  }
});

test('a file that is not a string does not hide a link that is skipped', () => {
  assert.equal(excludeFromLinkCheck({ file: 42, link: '/status/' }, RECORDS), true);
  assert.equal(excludeFromLinkCheck({ file: null, link: '/try/' }, RECORDS), true);
});

test('RECORDS_DIR is an absolute path that ends in docs/decisions', () => {
  assert.equal(isAbsolute(RECORDS_DIR), true);
  assert.equal(RECORDS_DIR.endsWith(join('docs', 'decisions')), true);
});

test('RECORDS_DIR is docs/decisions two levels above site/lib', () => {
  const lib = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'lib');
  assert.equal(RECORDS_DIR, resolve(lib, '..', '..', 'docs', 'decisions'));
});

test('the real records folder exists and holds a numbered record', () => {
  const names = readdirSync(RECORDS_DIR);
  assert.equal(names.some((name) => /^\d{4}.*\.md$/.test(name)), true);
});
