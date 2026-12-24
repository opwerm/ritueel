import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DEFAULT_PAGES, fileOf, main, nameOf } from '../scripts/take-pictures.mjs';

// These tests only call pure functions and the command line checks of main(). Every main() call here is
// one that parseArgs() or the same-name check refuses with exit code 2 before the script looks at the
// build folder, starts a server or starts Chrome. A call that passed the checks would do all of that, so
// no test makes one. Nothing here writes a file, waits, or depends on the clock.

// The themes and the widths of the pictures, as written in take-pictures.mjs (THEMES and SIZES).
const THEMES = ['light', 'dark'];
const WIDTHS = [1440, 390];

// main() writes its messages with console.error. The test replaces the write methods of the two streams
// for the duration of the call and puts them back afterwards. A refused command line returns before the
// first await in main(), so everything is written while the methods are replaced.
async function run(argv) {
  const out = [];
  const err = [];
  const writeOut = process.stdout.write;
  const writeErr = process.stderr.write;
  process.stdout.write = (chunk) => { out.push(String(chunk)); return true; };
  process.stderr.write = (chunk) => { err.push(String(chunk)); return true; };
  let pending;
  try {
    pending = main(argv);
  } finally {
    process.stdout.write = writeOut;
    process.stderr.write = writeErr;
  }
  const code = await pending;
  return { code, stdout: out.join(''), stderr: err.join('') };
}

const USAGE = /usage: site\/scripts\/take-pictures\.mjs <dist> <out-dir> \[--page <path>\]\.\.\./;

// ---- DEFAULT_PAGES

test('DEFAULT_PAGES holds 8 paths', () => {
  assert.ok(Array.isArray(DEFAULT_PAGES));
  assert.equal(DEFAULT_PAGES.length, 8);
});

test('every default page starts and ends with a slash', () => {
  for (const page of DEFAULT_PAGES) {
    assert.ok(page.startsWith('/'), page);
    assert.ok(page.endsWith('/'), page);
  }
});

test('the default pages are all different', () => {
  assert.equal(new Set(DEFAULT_PAGES).size, DEFAULT_PAGES.length);
});

test('the default pages get 8 different names', () => {
  const names = DEFAULT_PAGES.map(nameOf);
  assert.equal(new Set(names).size, names.length);
  assert.deepEqual(names, ['home', 'pki', 'guides_openpgp-sign-git', 'learn_what-is-a-root', 'how-it-works', 'glossary', 'design', 'status']);
});

// ---- nameOf

test('nameOf: the slash alone is home', () => {
  assert.equal(nameOf('/'), 'home');
});

test('nameOf: /pki/ is pki', () => {
  assert.equal(nameOf('/pki/'), 'pki');
});

test('nameOf: a slash inside the path becomes an underscore', () => {
  assert.equal(nameOf('/learn/what-is-a-root/'), 'learn_what-is-a-root');
});

test('nameOf: a path without the last slash gets the same name as with it', () => {
  assert.equal(nameOf('/pki'), 'pki');
  assert.equal(nameOf('/learn/what-is-a-root'), 'learn_what-is-a-root');
  assert.equal(nameOf('/pki'), nameOf('/pki/'));
});

test('nameOf: letters, digits, dot, underscore and hyphen stay as they are', () => {
  assert.equal(nameOf('/Ab-9.x_y/'), 'Ab-9.x_y');
});

test('nameOf: any other character becomes an underscore', () => {
  assert.equal(nameOf('/a b/c?d'), 'a_b_c_d');
  assert.equal(nameOf('/x%20y/'), 'x_20y');
  assert.equal(nameOf('/a:b/'), 'a_b');
});

test('nameOf: an underscore at the start or at the end is dropped', () => {
  assert.equal(nameOf('/a/b/'), 'a_b');
  assert.equal(nameOf('//a//'), 'a');
});

test('nameOf: a path with only odd characters gets the name "page"', () => {
  assert.equal(nameOf('//'), 'page');
  assert.equal(nameOf('/?/'), 'page');
  assert.equal(nameOf(''), 'page');
});

test('nameOf: two slashes are not home, they are "page"', () => {
  assert.notEqual(nameOf('//'), nameOf('/'));
  assert.equal(nameOf('//'), 'page');
});

// ---- fileOf

test('fileOf: the documented examples', () => {
  assert.equal(fileOf('/pki/', 'light', 1440), 'pki-light-1440.png');
  assert.equal(fileOf('/learn/what-is-a-root/', 'dark', 390), 'learn_what-is-a-root-dark-390.png');
  assert.equal(fileOf('/', 'light', 1440), 'home-light-1440.png');
});

test('fileOf: both themes and both widths of the script', () => {
  assert.equal(fileOf('/pki/', 'light', 1440), 'pki-light-1440.png');
  assert.equal(fileOf('/pki/', 'light', 390), 'pki-light-390.png');
  assert.equal(fileOf('/pki/', 'dark', 1440), 'pki-dark-1440.png');
  assert.equal(fileOf('/pki/', 'dark', 390), 'pki-dark-390.png');
});

test('fileOf: every default page, theme and width gives a .png name of the plain shape', () => {
  for (const page of DEFAULT_PAGES) {
    for (const theme of THEMES) {
      for (const width of WIDTHS) {
        const file = fileOf(page, theme, width);
        assert.ok(file.endsWith('.png'), file);
        assert.match(file, /^[A-Za-z0-9._-]+-(light|dark)-(1440|390)\.png$/, file);
      }
    }
  }
});

test('fileOf: no default file name has two underscores in a row or an underscore next to the hyphen before the theme', () => {
  for (const page of DEFAULT_PAGES) {
    for (const theme of THEMES) {
      for (const width of WIDTHS) {
        const file = fileOf(page, theme, width);
        assert.ok(!file.includes('__'), file);
        assert.ok(!file.includes(`_-${theme}`), file);
        assert.ok(!file.includes(`-_`), file);
      }
    }
  }
});

test('fileOf: the 32 default pictures all have different names', () => {
  const files = [];
  for (const page of DEFAULT_PAGES) {
    for (const theme of THEMES) {
      for (const width of WIDTHS) files.push(fileOf(page, theme, width));
    }
  }
  assert.equal(files.length, 32);
  assert.equal(new Set(files).size, 32);
});

// ---- main: a wrong command line, refused before anything else happens

test('main: no arguments gives exit 2, a message and the usage on standard error', async () => {
  const r = await run([]);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /take-pictures: give the build folder and the folder for the pictures/);
  assert.match(r.stderr, USAGE);
});

test('main: one argument only gives exit 2', async () => {
  const r = await run(['a']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /give the build folder and the folder for the pictures/);
  assert.match(r.stderr, USAGE);
});

test('main: three folders give exit 2', async () => {
  const r = await run(['a', 'b', 'c']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /give the build folder and the folder for the pictures/);
});

test('main: an unknown option gives exit 2 and names the option', async () => {
  const r = await run(['a', 'b', '--bogus']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /take-pictures: unknown option --bogus/);
  assert.match(r.stderr, USAGE);
});

test('main: --page without a value gives exit 2', async () => {
  const r = await run(['a', 'b', '--page']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /take-pictures: --page needs a path that starts with "\/"/);
  assert.match(r.stderr, USAGE);
});

test('main: --page with a value that does not start with a slash gives exit 2', async () => {
  const r = await run(['a', 'b', '--page', 'pki/']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /--page needs a path that starts with "\/"/);
});

test('main: the same page given twice gives exit 2 and names both pages', async () => {
  const r = await run(['a', 'b', '--page', '/a/b/', '--page', '/a/b/']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /the pages \/a\/b\/ and \/a\/b\/ would get the same file name \(a_b-<theme>-<width>\.png\)/);
  assert.match(r.stderr, USAGE);
});

test('main: two different pages with the same name give exit 2 (an underscore and a slash)', async () => {
  assert.equal(nameOf('/a/b/'), nameOf('/a_b/'));
  const r = await run(['a', 'b', '--page', '/a/b/', '--page', '/a_b/']);
  assert.equal(r.code, 2);
  assert.equal(r.stdout, '');
  assert.match(r.stderr, /the pages \/a\/b\/ and \/a_b\/ would get the same file name \(a_b-<theme>-<width>\.png\)/);
});

test('main: two different pages with the same name give exit 2 (with and without the last slash)', async () => {
  assert.equal(nameOf('/pki'), nameOf('/pki/'));
  const r = await run(['a', 'b', '--page', '/pki', '--page', '/pki/']);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /the pages \/pki and \/pki\/ would get the same file name \(pki-<theme>-<width>\.png\)/);
});

test('main: a page named "page" and a page of odd characters give exit 2', async () => {
  assert.equal(nameOf('//'), nameOf('/page/'));
  const r = await run(['a', 'b', '--page', '/page/', '--page', '//']);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /would get the same file name \(page-<theme>-<width>\.png\)/);
});

test('main: the page order does not matter for the same-name refusal', async () => {
  const r = await run(['a', 'b', '--page', '/a_b/', '--page', '/a/b/']);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /the pages \/a_b\/ and \/a\/b\/ would get the same file name/);
});
