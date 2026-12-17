import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, lstatSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';

const { frontMatter, syncContent } = await import('../scripts/sync-content.mjs');

// What these tests pin: how syncContent reacts to a listed page that is missing, that is not a
// file, or whose bytes it cannot accept, and that a failed run leaves the target as it was.
//
// Every call gives the page settings of exactly the listed pages (see pagesFor), so that an error
// holds only the problem a test is about and not a missing or a spare entry of the settings.
//
// Two checks stand in front of the read of a page. First the list check (site/lib/published.mjs)
// walks docs/ and throws, naming the line of site/published.txt, for a listed path that is not a
// file of docs/: a missing file and a folder both end there. Only an entry that the walk lists
// but that cannot be used as a file reaches the messages of the copy loop itself ("listed in
// site/published.txt, but docs/<file> does not exist" and "docs/<file> is not a file"): a link to
// nothing, or an entry that is neither a file nor a folder. A socket is such an entry and needs no
// link, so the tests below use one for the loop's "is not a file" message.

// --- helpers ---------------------------------------------------------------------------------

// A fresh temporary folder, removed after the test. The repository tree is tmp/root.
function makeTmp(t) {
  const tmp = mkdtempSync(join(tmpdir(), 'sync-content-read-'));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));
  return { tmp, root: join(tmp, 'root') };
}

function put(root, rel, data = 'x\n') {
  const p = join(root, ...rel.split('/'));
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, data);
}

// An entry of site/pages.mjs for every listed file: all the sync needs is a description.
const pagesFor = (list) => Object.fromEntries(list.map((file) => [file, { description: `About ${file}.` }]));

// docs: { 'a/b.md': text | Buffer }, list: the lines of site/published.txt. Returns the page
// settings for the listed pages (blank and comment lines of the list name no page).
function makeRoot(root, docs, list) {
  mkdirSync(join(root, 'docs'), { recursive: true });
  for (const [rel, data] of Object.entries(docs)) put(root, `docs/${rel}`, data);
  put(root, 'site/published.txt', list.length ? list.join('\n') + '\n' : '');
  mkdirSync(join(root, 'site', 'src', 'content'), { recursive: true });
  return pagesFor(list.filter((line) => line !== '' && !line.startsWith('#')));
}

const targetOf = (root) => join(root, 'site', 'src', 'content', 'docs');

const present = (p) => {
  try {
    lstatSync(p);
    return true;
  } catch {
    return false;
  }
};

// The files below dir, sorted, with forward slashes.
function listFiles(dir, prefix = '') {
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) out.push(...listFiles(join(dir, e.name), `${prefix}${e.name}/`));
    else out.push(prefix + e.name);
  }
  return out.sort();
}

// The Error that syncContent throws, or a failure of the test when it does not throw.
function thrown(root, pages) {
  try {
    syncContent({ root, pages });
  } catch (e) {
    assert.ok(e instanceof Error, 'it must throw an Error');
    return e;
  }
  assert.fail('syncContent must throw');
}

// Makes a socket at `at`: an entry that is neither a file nor a folder, without any link.
// Returns whether it exists; the test is skipped when the platform cannot make one.
async function makeSocket(t, at) {
  if (process.platform === 'win32') {
    t.skip('this platform has no socket files');
    return false;
  }
  const server = createServer();
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(at, resolve);
    });
  } catch (e) {
    t.skip(`a socket cannot be made here (${e.code})`);
    return false;
  }
  t.after(() => new Promise((resolve) => server.close(() => resolve())));
  return true;
}

// --- a page that is there ---------------------------------------------------------------------

test('a listed page that exists is copied with its front matter and its body', (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'page.md': '# page\n\nText.\n' }, ['page.md']);
  assert.deepEqual(syncContent({ root, pages }), ['page.md']);
  assert.deepEqual(listFiles(targetOf(root)), ['page.md']);
  // The front matter written from the title and the entry, a blank line, then the body without its title line.
  const expected = Buffer.from(`${frontMatter('page.md', 'page', pages['page.md'])}\nText.\n`, 'utf8');
  assert.deepEqual(readFileSync(join(targetOf(root), 'page.md')), expected);
});

test('a .md page with bytes that are not valid UTF-8 fails with its path, and nothing is written', (t) => {
  const { root } = makeTmp(t);
  const odd = Buffer.from([0x23, 0x20, 0xff, 0xfe, 0x0a, 0xe2, 0x82]); // a stray pair and a cut-off character
  const pages = makeRoot(root, { 'odd.md': odd }, ['odd.md']);
  const e = thrown(root, pages);
  assert.equal(e.message, 'odd.md: not valid UTF-8');
  assert.ok(!present(targetOf(root)));
});

// --- a page that is not there -----------------------------------------------------------------

test('a listed page that is missing fails, names the file and its line in the list', (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'ok.md': '# ok\n' }, ['ok.md', 'gone.md']);
  const e = thrown(root, pages);
  assert.equal(e.message, 'site/published.txt:2: gone.md is not a file of docs/');
  assert.equal(e.message.split('\n').length, 1);
});

test('a listed page that is a folder fails, names the file and its line in the list', (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'ok.md': '# ok\n', 'dir.md/inner.md': '# inner\n' }, ['dir.md', 'ok.md']);
  const e = thrown(root, pages);
  assert.equal(e.message, 'site/published.txt:1: dir.md is not a file of docs/');
});

test('a listed page in a sub-folder that is missing is named with its folder', (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'ok.md': '# ok\n', 'guide/other.md': '# other\n' }, ['# pages', 'ok.md', '', 'guide/x.md']);
  const e = thrown(root, pages);
  assert.equal(e.message, 'site/published.txt:4: guide/x.md is not a file of docs/');
});

test('a listed page whose sub-folder is missing is named with its folder', (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'ok.md': '# ok\n' }, ['ok.md', 'guide/deep/x.md']);
  const e = thrown(root, pages);
  assert.equal(e.message, 'site/published.txt:2: guide/deep/x.md is not a file of docs/');
});

// --- a failed run leaves the target as it was ----------------------------------------------------

// The target is emptied only after every page has been read and prepared without a problem, and
// the copies are written after that. A run that fails while the pages are read therefore removes
// nothing and writes nothing: the old files stay and the good page is not copied.
test('after a missing page the old target is untouched and the good page is not written', (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'ok.md': '# ok\n' }, ['ok.md', 'gone.md']);
  put(root, 'site/src/content/docs/stale.md', 'stale\n');
  put(root, 'site/src/content/docs/old/deep.md', 'old\n');
  thrown(root, pages);
  assert.deepEqual(listFiles(targetOf(root)), ['old/deep.md', 'stale.md']);
  assert.equal(readFileSync(join(targetOf(root), 'stale.md'), 'utf8'), 'stale\n');
  assert.equal(readFileSync(join(targetOf(root), 'old', 'deep.md'), 'utf8'), 'old\n');
  assert.ok(!present(join(targetOf(root), 'ok.md')));
});

test('after a missing page a target that was not there is not made', (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'ok.md': '# ok\n' }, ['ok.md', 'guide/x.md']);
  assert.ok(!present(targetOf(root)));
  thrown(root, pages);
  assert.ok(!present(targetOf(root)));
});

test('after a page that is a folder the old target is untouched', (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'ok.md': '# ok\n', 'dir.md/inner.md': '# inner\n' }, ['ok.md', 'dir.md']);
  put(root, 'site/src/content/docs/stale.md', 'stale\n');
  thrown(root, pages);
  assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  assert.deepEqual(listFiles(join(root, 'docs')), ['dir.md/inner.md', 'ok.md']);
});

// --- a page that cannot be used as a file --------------------------------------------------------

test('a listed entry that is not a file fails with the "is not a file" message, and nothing is written', async (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'ok.md': '# ok\n' }, ['ok.md', 'sock.md']);
  if (!(await makeSocket(t, join(root, 'docs', 'sock.md')))) return;
  put(root, 'site/src/content/docs/stale.md', 'stale\n');
  const e = thrown(root, pages);
  assert.equal(e.message, 'sock.md: docs/sock.md is not a file');
  assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  assert.equal(readFileSync(join(targetOf(root), 'stale.md'), 'utf8'), 'stale\n');
});

test('a listed entry that is not a file, in a sub-folder, is named with its folder', async (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'guide/ok.md': '# ok\n' }, ['guide/ok.md', 'guide/sock.md']);
  if (!(await makeSocket(t, join(root, 'docs', 'guide', 'sock.md')))) return;
  const e = thrown(root, pages);
  assert.equal(e.message, 'guide/sock.md: docs/guide/sock.md is not a file');
});

// --- more than one problem -----------------------------------------------------------------------

// The problems of the copy loop are collected, in the order of the list, and thrown as one Error
// with one line each. (A missing page is not one of them: the list check throws for it first, alone.)
test('two problems with one good page give one error with a line for each, and nothing is written', async (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'ok.md': '# ok\n', 'bad.mdx': Buffer.from([0x23, 0x20, 0xff, 0xfe, 0x0a]) }, ['ok.md', 'bad.mdx', 'sock.md']);
  if (!(await makeSocket(t, join(root, 'docs', 'sock.md')))) return;
  put(root, 'site/src/content/docs/stale.md', 'stale\n');
  const e = thrown(root, pages);
  assert.deepEqual(e.message.split('\n'), ['bad.mdx: not valid UTF-8', 'sock.md: docs/sock.md is not a file']);
  assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
});

test('two entries that are not files give one error with a line for each', async (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'ok.md': '# ok\n' }, ['one.md', 'ok.md', 'guide/two.md']);
  mkdirSync(join(root, 'docs', 'guide'), { recursive: true });
  if (!(await makeSocket(t, join(root, 'docs', 'one.md')))) return;
  if (!(await makeSocket(t, join(root, 'docs', 'guide', 'two.md')))) return;
  const e = thrown(root, pages);
  assert.equal(e.message, 'one.md: docs/one.md is not a file\nguide/two.md: docs/guide/two.md is not a file');
});

// --- bytes that are not valid UTF-8 ---------------------------------------------------------------

// Every page is read as text, a .md page too (see the test of a .md page above), so the same
// report applies to an .mdx page.
test('an .mdx page that is not valid UTF-8 fails with its path, and the good page is not written', (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(
    root,
    {
      'ok.md': '# ok\n',
      'guide/stray.mdx': Buffer.from([0x23, 0x20, 0xff, 0xfe, 0x0a]),
    },
    ['ok.md', 'guide/stray.mdx'],
  );
  put(root, 'site/src/content/docs/stale.md', 'stale\n');
  const e = thrown(root, pages);
  assert.equal(e.message, 'guide/stray.mdx: not valid UTF-8');
  assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
});

test('an .mdx page that ends in a cut-off character fails with its path', (t) => {
  const { root } = makeTmp(t);
  const pages = makeRoot(root, { 'cut.mdx': Buffer.concat([Buffer.from('# T\n\nText '), Buffer.from([0xe2, 0x82])]) }, ['cut.mdx']);
  const e = thrown(root, pages);
  assert.equal(e.message, 'cut.mdx: not valid UTF-8');
});
