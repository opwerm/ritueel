import assert from 'node:assert/strict';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

// Whether the real clone already has the generated folder, read before the module is loaded.
// (The path comes from this file's place: site/test/ is two levels below the repository root.)
const REAL_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const present = (p) => {
  try {
    lstatSync(p);
    return true;
  } catch {
    return false;
  }
};
const REAL_GENERATED = join(REAL_ROOT, 'site', 'src', 'content', 'docs');
const generatedBefore = present(REAL_GENERATED);

const { STARLIGHT_COMPONENTS, defaultRoot, frontMatter, parsePage, preparePages, rewriteMdxImports, syncContent } = await import(
  '../scripts/sync-content.mjs'
);
const { EDIT_BASE, PAGE_KEYS, githubUrl, pagesProblems } = await import('../lib/published.mjs');

// --- helpers ---------------------------------------------------------------------------------

// Runs fn(tmp, root) in a fresh temp folder, removed afterwards. The repository tree is tmp/root.
function withTmp(fn) {
  const tmp = mkdtempSync(join(tmpdir(), 'sync-content-'));
  try {
    return fn(tmp, join(tmp, 'root'));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

function put(root, rel, data = 'x\n') {
  const p = join(root, ...rel.split('/'));
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, data);
}

// docs: { 'a/b.md': text | Buffer }, list: the lines of site/published.txt.
function makeRoot(root, docs, list, { content = true } = {}) {
  mkdirSync(join(root, 'docs'), { recursive: true });
  for (const [rel, data] of Object.entries(docs)) put(root, `docs/${rel}`, data);
  put(root, 'site/published.txt', list.length ? list.join('\n') + '\n' : '');
  if (content) mkdirSync(join(root, 'site', 'src', 'content'), { recursive: true });
}

const targetOf = (root) => join(root, 'site', 'src', 'content', 'docs');

// An entry of site/pages.mjs for every listed file: all the sync needs is a description.
const pagesFor = (list) => Object.fromEntries(list.map((file) => [file, { description: `About ${file}.` }]));

// The bytes of a copy: the front matter, a blank line, then the body.
const copyOf = (file, title, entry, body) => Buffer.from(`${frontMatter(file, title, entry)}\n${body}`, 'utf8');

// The copy of `file` under the target of `root`.
const readCopy = (root, file) => readFileSync(join(targetOf(root), ...file.split('/')));

// The files below dir (not following links), sorted, with forward slashes.
function listFiles(dir, prefix = '') {
  const out = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) out.push(...listFiles(join(dir, e.name), `${prefix}${e.name}/`));
    else out.push(prefix + e.name);
  }
  return out.sort();
}

// Makes a link, or skips the test when the platform cannot. Returns whether the link exists.
function link(t, to, at) {
  try {
    symlinkSync(to, at);
    return true;
  } catch (e) {
    t.skip(`this platform cannot make symbolic links (${e.code})`);
    return false;
  }
}

const posix = (p) => p.split(sep).join('/');

// --- the rewrite of imports ------------------------------------------------------------------

const ROOT = join(tmpdir(), 'sync-content-fake-root'); // never touched: the function only works on paths
const FIG = join(ROOT, 'site', 'src', 'components', 'Figure.astro');
const STAR = join(ROOT, 'site', 'node_modules', '@astrojs', 'starlight', 'dist', 'components.ts');

// The path a docs page writes to reach `target`.
const fromSource = (file, target, root = ROOT) => posix(relative(resolve(root, 'docs', dirname(file)), target));
// The path the copy must write to reach `target`.
const fromCopy = (file, target, root = ROOT) => {
  const rel = posix(relative(resolve(root, 'site', 'src', 'content', 'docs', dirname(file)), target));
  return rel.startsWith('../') ? rel : `./${rel}`;
};
const rw = (text, file = 'guide/x.mdx') => rewriteMdxImports(text, file, ROOT);

for (const file of ['a.mdx', 'guide/x.mdx', 'guide/deep/y.mdx']) {
  test(`component import in ${file} gets the path from the copy`, () => {
    const src = `import Figure from '${fromSource(file, FIG)}';\n`;
    assert.equal(rw(src, file), `import Figure from '${fromCopy(file, FIG)}';\n`);
  });

  test(`Starlight import in ${file} becomes the package name`, () => {
    const src = `import { Card } from '${fromSource(file, STAR)}';\n`;
    assert.equal(rw(src, file), `import { Card } from '${STARLIGHT_COMPONENTS}';\n`);
  });
}

test('the depth-1 component path is written as expected', () => {
  assert.equal(
    rw("import Figure from '../../site/src/components/Figure.astro';\n", 'guide/x.mdx'),
    "import Figure from '../../../components/Figure.astro';\n",
  );
});

test('the package name is the Starlight components entry', () => {
  assert.equal(STARLIGHT_COMPONENTS, '@astrojs/starlight/components');
});

test('quotes, semicolon and trailing comment are kept', () => {
  const spec = fromSource('guide/x.mdx', FIG);
  const to = fromCopy('guide/x.mdx', FIG);
  assert.equal(rw(`import F from '${spec}';\n`), `import F from '${to}';\n`);
  assert.equal(rw(`import F from "${spec}";\n`), `import F from "${to}";\n`);
  assert.equal(rw(`import F from "${spec}"\n`), `import F from "${to}"\n`);
  assert.equal(rw(`import F from '${spec}'; // the figure\n`), `import F from '${to}'; // the figure\n`);
  assert.equal(rw(`import F from '${spec}' // it's the figure\n`), `import F from '${to}' // it's the figure\n`);
  assert.equal(rw(`  import F from '${spec}';\n`), `  import F from '${to}';\n`);
  assert.equal(rw(`import '${spec}';\n`), `import '${to}';\n`);
});

test('a package import is left alone', () => {
  const text = "import x from 'astro:content';\nimport { z } from \"astro:content\";\nimport y from 'some-package/sub';\n";
  assert.equal(rw(text), text);
});

test('an import inside a backtick fence is left alone', () => {
  const text = "text\n```js\nimport F from '../../site/src/components/Figure.astro';\nimport x from './local.js';\n```\n";
  assert.equal(rw(text), text);
});

test('an import inside a tilde fence is left alone', () => {
  const text = "text\n~~~\nimport F from '../../site/src/components/Figure.astro';\nimport x from './local.js';\n~~~\n";
  assert.equal(rw(text), text);
});

test('an import inside a longer fence is left alone, and the first import after it is rewritten', () => {
  const spec = fromSource('guide/x.mdx', FIG);
  const to = fromCopy('guide/x.mdx', FIG);
  const text = `\`\`\`\`md\n\`\`\`\nimport x from './local.js';\n\`\`\`\n\`\`\`\`\nimport F from '${spec}';\n`;
  assert.equal(rw(text), text.replace(spec, to));
});

test('a line of the front matter that starts with import is left alone', () => {
  const text = "---\nimport: '../../site/src/components/Figure.astro'\ntitle: T\n---\nBody.\n";
  assert.equal(rw(text), text);
});

test('an import after the front matter is rewritten', () => {
  const spec = fromSource('guide/x.mdx', FIG);
  const to = fromCopy('guide/x.mdx', FIG);
  assert.equal(rw(`---\ntitle: T\n---\nimport F from '${spec}';\n`), `---\ntitle: T\n---\nimport F from '${to}';\n`);
});

test('the word import inside a sentence is left alone', () => {
  const text = "We use the import statement here.\nThis line says import './local.js' in the middle.\nImports are fine; important too.\n";
  assert.equal(rw(text), text);
});

test('a relative import of another shape throws with the file and the line', () => {
  assert.throws(
    () => rw("title\n\nimport x from './local.js';\n"),
    (e) => e.message.startsWith('guide/x.mdx:3:'),
  );
  assert.throws(
    () => rw("import x from '../../site/src/lib/x.mjs';\n"),
    (e) => e.message.startsWith('guide/x.mdx:1:'),
  );
  assert.throws(
    () => rw("import x from '../../site/src/components/x.js';\n"),
    (e) => e.message.startsWith('guide/x.mdx:1:'),
  );
  assert.throws(
    () => rw("import x from '../site/src/lib/x.mjs';\n", 'a.mdx'),
    (e) => e.message.startsWith('a.mdx:1:'),
  );
});

test('an import that spans two lines throws with the line of its start', () => {
  assert.throws(
    () => rw("text\nimport {\n  A,\n} from '../../site/src/components/A.astro';\n"),
    (e) => e.message.startsWith('guide/x.mdx:2:'),
  );
});

test('all other lines come back unchanged', () => {
  const spec = fromSource('guide/x.mdx', FIG);
  const to = fromCopy('guide/x.mdx', FIG);
  const lines = ['---', 'title: T', '---', `import F from '${spec}';`, '', '# Head', '  indented  ', 'tab\there', 'ünï ✓', '<Figure />', ''];
  const out = rw(lines.join('\n')).split('\n');
  assert.equal(out.length, lines.length);
  lines.forEach((line, i) => assert.equal(out[i], i === 3 ? `import F from '${to}';` : line));
});

test('CRLF endings are kept', () => {
  const spec = fromSource('guide/x.mdx', FIG);
  const to = fromCopy('guide/x.mdx', FIG);
  const text = `---\r\ntitle: T\r\n---\r\nimport F from '${spec}';\r\nimport G from "${spec}"\r\n\r\nText.\r\n`;
  assert.equal(rw(text), text.replaceAll(spec, to));
});

test('CRLF text: an import with a trailing comment is rewritten', () => {
  const spec = fromSource('guide/x.mdx', FIG);
  const to = fromCopy('guide/x.mdx', FIG);
  const text = `import F from '${spec}'; // the figure\r\nText.\r\n`;
  assert.equal(rw(text), text.replace(spec, to));
});

test('CRLF text: an import inside a fence is left alone', () => {
  const text = "text\r\n```js\r\nimport x from './local.js';\r\n```\r\nmore\r\n";
  assert.equal(rw(text), text);
});

// --- syncContent -----------------------------------------------------------------------------

test('only listed files are copied, nested folders are created, the list order is returned', () => {
  withTmp((tmp, root) => {
    const list = ['guide/x.md', 'a.md', 'guide/deep/y.md'];
    makeRoot(
      root,
      {
        'a.md': '# a\n\nText a.\n',
        'guide/x.md': '# x\n\nText x.\n',
        'guide/deep/y.md': '# y\n\nText y.\n',
        'unlisted.md': '# no\n',
        'guide/unlisted.md': '# no\n',
      },
      list,
    );
    const pages = pagesFor(list);
    const got = syncContent({ root, pages });
    assert.deepEqual(got, list);
    assert.deepEqual(listFiles(targetOf(root)), ['a.md', 'guide/deep/y.md', 'guide/x.md']);
    assert.ok(readCopy(root, 'guide/deep/y.md').equals(copyOf('guide/deep/y.md', 'y', pages['guide/deep/y.md'], 'Text y.\n')));
  });
});

test('the body of a copy is byte for byte the text after the title, with CRLF and non-ASCII text', () => {
  withTmp((tmp, root) => {
    const list = ['crlf.md', 'utf8.md', 'imp.md', 'blank.md', 'bare.md'];
    const cases = {
      'crlf.md': ['# T\r\n\r\nline one\r\nline two\r\n', 'T', 'line one\r\nline two\r\n'],
      'utf8.md': ['# Grüße\n\nSmörgåsbord — 日本語 ✓\n', 'Grüße', 'Smörgåsbord — 日本語 ✓\n'],
      // a .md page is never rewritten
      'imp.md': ["# I\n\nimport x from './local.js';\n\nText.\n", 'I', "import x from './local.js';\n\nText.\n"],
      // the blank lines after the title are dropped, the ones inside the body are kept
      'blank.md': ['# B\n\n\n\nOne.\n\n\nTwo.', 'B', 'One.\n\n\nTwo.'],
      'bare.md': ['# Only a title', 'Only a title', ''],
    };
    makeRoot(root, Object.fromEntries(list.map((f) => [f, Buffer.from(cases[f][0], 'utf8')])), list);
    const pages = pagesFor(list);
    syncContent({ root, pages });
    for (const file of list) {
      const [, title, body] = cases[file];
      assert.ok(readCopy(root, file).equals(copyOf(file, title, pages[file], body)), `${file}: the copy differs`);
    }
  });
});

test('a page that is not valid UTF-8 fails, names the file, and the stale file stays', () => {
  withTmp((tmp, root) => {
    const odd = Buffer.from([0x23, 0x20, 0xff, 0xfe, 0x0d, 0x0a, 0x00, 0x41]); // "# " then bytes that are not UTF-8
    makeRoot(root, { 'ok.md': '# ok\n', 'odd.md': odd }, ['ok.md', 'odd.md']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    assert.throws(() => syncContent({ root, pages: pagesFor(['ok.md', 'odd.md']) }), /odd\.md: not valid UTF-8/);
    assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  });
});

test('a page that starts with front matter fails, names the file, and the stale file stays', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'ok.md': '# ok\n', 'front.md': '---\ntitle: T\n---\n\n# T\n' }, ['ok.md', 'front.md']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    assert.throws(() => syncContent({ root, pages: pagesFor(['ok.md', 'front.md']) }), /front\.md: starts with front matter/);
    assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  });
});

test('a page whose first line is not an H1 fails, names the file, and the stale file stays', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'ok.md': '# ok\n', 'h2.md': '## T\n\nText.\n' }, ['ok.md', 'h2.md']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    assert.throws(() => syncContent({ root, pages: pagesFor(['ok.md', 'h2.md']) }), /h2\.md: the first line of text is not an H1/);
    assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  });
});

test('a page with no entry fails and an entry for an unlisted page fails, both at once, and the stale file stays', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n', 'b.md': '# b\n' }, ['a.md', 'b.md']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    const pages = { 'a.md': { description: 'About a.' }, 'other.md': { description: 'About other.' } };
    let error;
    try {
      syncContent({ root, pages });
    } catch (e) {
      error = e;
    }
    assert.ok(error instanceof Error, 'it must throw');
    assert.match(error.message, /b\.md: no entry/);
    assert.match(error.message, /other\.md is not in site\/published\.txt/);
    assert.equal(error.message.split('\n').length, 2);
    assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  });
});

test('an entry with an unknown key or no description fails and nothing is removed', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n', 'b.md': '# b\n' }, ['a.md', 'b.md']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    const pages = { 'a.md': { description: 'About a.', slug: 'a' }, 'b.md': {} };
    assert.throws(
      () => syncContent({ root, pages }),
      (e) => /a\.md: unknown key "slug"/.test(e.message) && /b\.md: no description/.test(e.message),
    );
    assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  });
});

test('an empty list gives an empty folder and an empty result', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, []);
    put(root, 'site/src/content/docs/old.md');
    assert.deepEqual(syncContent({ root, pages: {} }), []);
    assert.deepEqual(listFiles(targetOf(root)), []);
  });
});

test('a stale file and a stale empty folder are gone after the run', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md']);
    put(root, 'site/src/content/docs/stale.md');
    put(root, 'site/src/content/docs/old/deep/stale.md');
    mkdirSync(join(targetOf(root), 'empty-old', 'inner'), { recursive: true });
    syncContent({ root, pages: pagesFor(['a.md']) });
    assert.deepEqual(listFiles(targetOf(root)), ['a.md']);
    assert.ok(!present(join(targetOf(root), 'stale.md')));
    assert.ok(!present(join(targetOf(root), 'old')));
    assert.ok(!present(join(targetOf(root), 'empty-old')));
  });
});

test('a target that is a link to docs/ becomes a folder and docs/ keeps every file', (t) => {
  withTmp((tmp, root) => {
    const docs = { 'a.md': '# a\n', 'guide/x.md': '# x\n', 'unlisted.md': '# unlisted\n', 'decisions/0001-a.md': '# rec\n' };
    makeRoot(root, docs, ['a.md', 'guide/x.md']);
    if (!link(t, join(root, 'docs'), targetOf(root))) return;
    assert.ok(lstatSync(targetOf(root)).isSymbolicLink());
    syncContent({ root, pages: pagesFor(['a.md', 'guide/x.md']) });
    const st = lstatSync(targetOf(root));
    assert.ok(st.isDirectory() && !st.isSymbolicLink(), 'the target is a real folder');
    assert.deepEqual(listFiles(targetOf(root)), ['a.md', 'guide/x.md']);
    assert.deepEqual(listFiles(join(root, 'docs')), Object.keys(docs).sort());
    for (const [rel, data] of Object.entries(docs)) assert.equal(readFileSync(join(root, 'docs', rel), 'utf8'), data);
  });
});

test('guard: site/src/content missing fails and removes nothing', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md'], { content: false });
    put(root, 'site/src/keep.txt', 'keep\n');
    assert.throws(() => syncContent({ root, pages: pagesFor(['a.md']) }), /is missing/);
    assert.equal(readFileSync(join(root, 'site', 'src', 'keep.txt'), 'utf8'), 'keep\n');
    assert.ok(!present(join(root, 'site', 'src', 'content')));
    assert.deepEqual(listFiles(join(root, 'docs')), ['a.md']);
  });
});

test('guard: site/src/content as a link to another folder fails and that folder keeps its files', (t) => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md'], { content: false });
    put(tmp, 'other/docs/keep.md', 'keep\n');
    put(tmp, 'other/keep2.md', 'keep2\n');
    mkdirSync(join(root, 'site', 'src'), { recursive: true });
    if (!link(t, join(tmp, 'other'), join(root, 'site', 'src', 'content'))) return;
    assert.throws(() => syncContent({ root, pages: pagesFor(['a.md']) }), /not a plain folder/);
    assert.deepEqual(listFiles(join(tmp, 'other')), ['docs/keep.md', 'keep2.md']);
    assert.equal(readFileSync(join(tmp, 'other', 'docs', 'keep.md'), 'utf8'), 'keep\n');
    assert.ok(lstatSync(join(root, 'site', 'src', 'content')).isSymbolicLink());
  });
});

test('guard: site/src as a link to another folder fails and that folder keeps its files', (t) => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md'], { content: false });
    put(tmp, 'other/content/docs/keep.md', 'keep\n');
    if (!link(t, join(tmp, 'other'), join(root, 'site', 'src'))) return;
    assert.throws(() => syncContent({ root, pages: pagesFor(['a.md']) }), /reached through a link/);
    assert.deepEqual(listFiles(join(tmp, 'other')), ['content/docs/keep.md']);
  });
});

test('guard: a target that is a plain file fails and stays', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md']);
    put(root, 'site/src/content/docs', 'i am a file\n');
    assert.throws(() => syncContent({ root, pages: pagesFor(['a.md']) }), /neither a folder nor a link/);
    assert.equal(readFileSync(targetOf(root), 'utf8'), 'i am a file\n');
  });
});

test('a missing target folder is made', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md']);
    assert.ok(!present(targetOf(root)));
    syncContent({ root, pages: pagesFor(['a.md']) });
    assert.deepEqual(listFiles(targetOf(root)), ['a.md']);
  });
});

test('a listed file that is not in docs/ fails, names the file, and the stale file stays', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md', 'missing.md']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    assert.throws(() => syncContent({ root, pages: pagesFor(['a.md', 'missing.md']) }), /missing\.md/);
    assert.equal(readFileSync(join(targetOf(root), 'stale.md'), 'utf8'), 'stale\n');
    assert.ok(!present(join(targetOf(root), 'a.md')));
  });
});

test('a listed file that cannot be read fails, names the file, and the stale file stays', (t) => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md', 'gone.md']);
    if (!link(t, join(tmp, 'nowhere.md'), join(root, 'docs', 'gone.md'))) return; // a link to nothing
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    assert.throws(() => syncContent({ root, pages: pagesFor(['a.md', 'gone.md']) }), /gone\.md/);
    assert.equal(readFileSync(join(targetOf(root), 'stale.md'), 'utf8'), 'stale\n');
    assert.ok(!present(join(targetOf(root), 'a.md')));
  });
});

test('two bad pages give one error that names both, and nothing is removed', () => {
  withTmp((tmp, root) => {
    makeRoot(
      root,
      {
        'ok.md': '# ok\n',
        'bad/one.mdx': "# One\n\nimport x from './local.js';\n",
        'bad/two.mdx': "# Two\n\nimport y from '../../site/src/lib/y.mjs';\n",
      },
      ['ok.md', 'bad/one.mdx', 'bad/two.mdx'],
    );
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    let error;
    try {
      syncContent({ root, pages: pagesFor(['ok.md', 'bad/one.mdx', 'bad/two.mdx']) });
    } catch (e) {
      error = e;
    }
    assert.ok(error instanceof Error, 'it must throw');
    assert.match(error.message, /bad\/one\.mdx:3:/);
    assert.match(error.message, /bad\/two\.mdx:3:/);
    assert.equal(error.message.split('\n').length, 2);
    assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  });
});

test('an .mdx page that is not valid UTF-8 fails and names the file', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'bad.mdx': Buffer.from([0x23, 0x20, 0xff, 0xfe, 0x0a]) }, ['bad.mdx']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    assert.throws(() => syncContent({ root, pages: pagesFor(['bad.mdx']) }), /bad\.mdx: not valid UTF-8/);
    assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  });
});

test('an .mdx copy differs from the text after the title only in the import lines', () => {
  withTmp((tmp, root) => {
    const body = (file) =>
      [
        '# T',
        '',
        `import Figure from '${fromSource(file, join(root, 'site', 'src', 'components', 'Figure.astro'), root)}';`,
        `import { Card } from "${fromSource(file, join(root, 'site', 'node_modules', '@astrojs', 'starlight', 'dist', 'components.ts'), root)}"`,
        "import { z } from 'astro:content';",
        '',
        'Some text with the word import in it.',
        '',
        '```js',
        "import q from './local.js';",
        '```',
        '',
        '<Figure />',
        'Grüße ✓',
        '',
      ].join('\n');
    const files = ['top.mdx', 'guide/x.mdx', 'guide/deep/y.mdx'];
    makeRoot(root, Object.fromEntries(files.map((p) => [p, body(p)])), files);
    const pages = pagesFor(files);
    syncContent({ root, pages });
    for (const file of files) {
      // the source without its title line and the blank line after it
      const src = readFileSync(join(root, 'docs', file), 'utf8').split('\n').slice(2);
      const fm = frontMatter(file, 'T', pages[file]);
      const all = readCopy(root, file).toString('utf8');
      assert.ok(all.startsWith(`${fm}\n`), `${file}: the front matter comes first`);
      const copy = all.slice(fm.length + 1).split('\n');
      assert.equal(copy.length, src.length, file);
      const changed = src.map((line, i) => (line === copy[i] ? -1 : i)).filter((i) => i >= 0);
      assert.deepEqual(changed, [0, 1], `${file}: the changed lines`);
      assert.equal(copy[0], `import Figure from '${fromCopy(file, join(root, 'site', 'src', 'components', 'Figure.astro'), root)}';`);
      assert.equal(copy[1], `import { Card } from "${STARLIGHT_COMPONENTS}"`);
    }
  });
});

// --- parsePage -------------------------------------------------------------------------------

// The text of a page from the start of its body.
const bodyOf = (text, file = 'a/b.md') => text.slice(parsePage(text, file).bodyAt);

test('parsePage refuses front matter and names the file', () => {
  for (const text of ['---\ntitle: T\n---\n# T\n', '---\r\ntitle: T\r\n---\r\n# T\r\n', '---  \n# T\n']) {
    assert.throws(() => parsePage(text, 'a/b.md'), /^Error: a\/b\.md: starts with front matter/);
  }
});

test('parsePage refuses empty text and text of blank lines only', () => {
  for (const text of ['', '\n', '\n  \n\t\n', '   ']) {
    assert.throws(() => parsePage(text, 'a/b.md'), /^Error: a\/b\.md: has no text/, JSON.stringify(text));
  }
});

test('parsePage refuses a first line of text that is not an H1', () => {
  for (const text of ['## x\n', '### x\n', 'plain text\n', '#hashtag\n', '#\n', '# \n', '\n\nplain\n# T\n']) {
    assert.throws(() => parsePage(text, 'a/b.md'), /^Error: a\/b\.md: the first line of text is not an H1/, JSON.stringify(text));
  }
});

test('parsePage takes blank lines before the H1', () => {
  assert.equal(parsePage('\n\n# T\n\nBody.\n', 'a/b.md').title, 'T');
  assert.equal(bodyOf('\n\n# T\n\nBody.\n'), 'Body.\n');
});

test('parsePage drops every blank line after the H1; the body starts at the first line with text', () => {
  assert.equal(bodyOf('# T\nBody.\n'), 'Body.\n');
  assert.equal(bodyOf('# T\n\nBody.\n'), 'Body.\n');
  assert.equal(bodyOf('# T\n\n\n\n\nBody.\n\nMore.\n'), 'Body.\n\nMore.\n');
  assert.equal(bodyOf('# T\n\n    indented\n'), '    indented\n');
});

test('parsePage: a page with only a title has an empty body', () => {
  assert.equal(bodyOf('# T\n'), '');
  assert.equal(bodyOf('# T'), '');
  assert.equal(bodyOf('# T\n\n\n'), '');
});

test('parsePage handles CRLF', () => {
  const text = '# T\r\n\r\n\r\nBody.\r\nMore.\r\n';
  assert.equal(parsePage(text, 'a/b.md').title, 'T');
  assert.equal(bodyOf(text), 'Body.\r\nMore.\r\n');
  assert.equal(parsePage('\r\n# T\r\n', 'a/b.md').title, 'T');
});

test('parsePage drops spaces and tabs after the title', () => {
  assert.equal(parsePage('# T   \n', 'a/b.md').title, 'T');
  assert.equal(parsePage('# T \t \n', 'a/b.md').title, 'T');
  assert.equal(parsePage('#\tT\n', 'a/b.md').title, 'T');
  assert.equal(parsePage('# Two  words \r\n', 'a/b.md').title, 'Two  words');
});

test('parsePage keeps the punctuation inside a title', () => {
  const titles = [
    'Why: a colon',
    'He said "so"',
    "It's here",
    'Is it so?',
    'It ends.',
    'The `result.json` file',
    'A [link](x) and *stress*',
    '# not a second marker',
    'Grüße — 日本語',
    'Tom & <b>Jerry</b>',
  ];
  for (const title of titles) assert.equal(parsePage(`# ${title}\n\nBody.\n`, 'a/b.md').title, title);
});

// --- frontMatter -----------------------------------------------------------------------------

// The value written after `key: ` on the line of the front matter that starts with `key: `.
function valueOf(fm, key) {
  const line = fm.split('\n').find((l) => l.startsWith(`${key}: `));
  assert.ok(line, `no line for ${key}`);
  return line.slice(key.length + 2);
}

test('frontMatter starts and ends with a line of three dashes, and ends with a newline', () => {
  const fm = frontMatter('a/b.md', 'T', { description: 'About it.' });
  const lines = fm.split('\n');
  assert.equal(lines[0], '---');
  assert.equal(lines.at(-1), '', 'the text ends with a newline');
  assert.equal(lines.at(-2), '---');
  assert.ok(fm.endsWith('\n---\n'));
  assert.equal(lines.filter((l) => l === '---').length, 2);
});

test('frontMatter with an empty entry is the title and the edit address only', () => {
  assert.equal(frontMatter('a/b.md', 'T', {}), `---\ntitle: "T"\neditUrl: "${EDIT_BASE}docs/a/b.md"\n---\n`);
});

test('frontMatter writes title first, then the keys of the entry in their order, then editUrl', () => {
  const entry = { flow: 'rows', description: 'About it.', template: 'splash', prev: false, tableOfContents: false, next: false };
  const keys = frontMatter('a/b.md', 'T', entry)
    .split('\n')
    .slice(1, -2)
    .map((l) => l.slice(0, l.indexOf(':')));
  assert.deepEqual(keys, ['title', 'flow', 'description', 'template', 'prev', 'tableOfContents', 'next', 'editUrl']);
});

test('frontMatter: every title is one line whose value parses back with JSON.parse', () => {
  const titles = [
    'Plain',
    'Why: a colon',
    'He said "so"',
    'A back\\slash',
    '# starts with a hash',
    '<span class="mark">ritu<b>eel</b></span> & more',
    "It's here? Yes.",
    '- a dash',
    'yes',
    '123',
    'Grüße — 日本語 ✓',
    'The `result.json` file',
  ];
  for (const title of titles) {
    const fm = frontMatter('a/b.md', title, {});
    assert.equal(fm.split('\n').length, 5, `${title}: one line for the title`);
    assert.equal(JSON.parse(valueOf(fm, 'title')), title);
  }
});

test('frontMatter: string, boolean and number values parse back with JSON.parse', () => {
  const entry = { description: 'It says "hi": a colon, a \\ and <b>HTML</b>, ünï ✓.', template: 'splash', tableOfContents: false, prev: true, order: 3, ratio: -1.5 };
  const fm = frontMatter('a/b.md', 'T', entry);
  for (const [key, value] of Object.entries(entry)) assert.deepEqual(JSON.parse(valueOf(fm, key)), value, key);
  assert.equal(valueOf(fm, 'tableOfContents'), 'false');
  assert.equal(valueOf(fm, 'order'), '3');
});

test('frontMatter: an object value is one line that parses back with JSON.parse', () => {
  const hero = { title: 'Which case: "yours"?', tagline: '<span class="mark" translate="no">ritu<b>eel</b></span>' };
  const fm = frontMatter('a/b.md', 'T', { description: 'About it.', hero });
  const line = fm.split('\n').find((l) => l.startsWith('hero: '));
  assert.ok(line && line.includes(': {"title": '), 'a mapping with a space after each colon');
  assert.deepEqual(JSON.parse(valueOf(fm, 'hero')), hero);
  const nested = { actions: [{ text: 'Go', link: '/x/' }], image: { file: 'a.svg' } };
  assert.deepEqual(JSON.parse(valueOf(frontMatter('a/b.md', 'T', { hero: nested }), 'hero')), nested);
});

test('frontMatter: editUrl is the edit base, docs/ and the path of the page', () => {
  for (const file of ['a.md', 'a/b.md', 'a/b/c.mdx']) {
    assert.equal(JSON.parse(valueOf(frontMatter(file, 'T', {}), 'editUrl')), `${EDIT_BASE}docs/${file}`);
  }
  assert.match(EDIT_BASE, /^https:\/\/.+\/edit\/[^/]+\/$/);
});

test('frontMatter does not change the entry it is given', () => {
  const entry = { description: 'About it.', hero: { title: 'T' } };
  const before = JSON.stringify(entry);
  frontMatter('a/b.md', 'T', entry);
  assert.equal(JSON.stringify(entry), before);
});

// --- pagesProblems ---------------------------------------------------------------------------

test('pagesProblems: a list and an object that match have no problem', () => {
  const list = ['a.md', 'b/c.mdx'];
  const pages = { 'a.md': { description: 'About a.' }, 'b/c.mdx': { description: 'About c.', template: 'splash', hero: { title: 'T' } } };
  assert.deepEqual(pagesProblems(list, pages), []);
  assert.deepEqual(pagesProblems([], {}), []);
  assert.deepEqual(pagesProblems(['a.md'], { 'a.md': { description: 'x' } }), [], 'the length of a description is not checked here');
});

test('pagesProblems: every key an entry may have is accepted', () => {
  const entry = { description: 'About a.', template: 'splash', hero: {}, flow: 'rows', tableOfContents: false, prev: false, next: false };
  assert.deepEqual(Object.keys(entry).sort(), [...PAGE_KEYS].sort());
  assert.deepEqual(pagesProblems(['a.md'], { 'a.md': entry }), []);
});

test('pagesProblems: the title and the edit address are not keys of an entry', () => {
  assert.ok(!PAGE_KEYS.includes('title') && !PAGE_KEYS.includes('editUrl'));
  assert.ok(!PAGE_KEYS.includes('slug') && !PAGE_KEYS.includes('sidebar'));
});

test('pagesProblems: a listed page with no entry', () => {
  const out = pagesProblems(['a.md', 'b.md'], { 'a.md': { description: 'About a.' } });
  assert.equal(out.length, 1);
  assert.match(out[0], /^b\.md: no entry in site\/pages\.mjs/);
});

test('pagesProblems: an entry for a path that is not listed', () => {
  const out = pagesProblems(['a.md'], { 'a.md': { description: 'About a.' }, 'x/y.md': { description: 'About y.' } });
  assert.equal(out.length, 1);
  assert.match(out[0], /x\/y\.md is not in site\/published\.txt/);
});

test('pagesProblems: an unknown key', () => {
  const out = pagesProblems(['a.md'], { 'a.md': { description: 'About a.', slug: 'a', sidebar: {} } });
  assert.equal(out.length, 2);
  assert.match(out[0], /a\.md: unknown key "slug"/);
  assert.match(out[1], /a\.md: unknown key "sidebar"/);
});

test('pagesProblems: an entry that is not an object', () => {
  for (const entry of ['text', 5, null, ['description'], true]) {
    const out = pagesProblems(['a.md'], { 'a.md': entry });
    assert.equal(out.length, 1, JSON.stringify(entry));
    assert.match(out[0], /a\.md: the entry is not an object/);
  }
});

test('pagesProblems: no description, an empty one, one of blanks, or one that is not text', () => {
  for (const entry of [{}, { description: '' }, { description: '   \n' }, { description: 5 }, { description: null }, { template: 'splash' }]) {
    const out = pagesProblems(['a.md'], { 'a.md': entry });
    assert.equal(out.length, 1, JSON.stringify(entry));
    assert.match(out[0], /a\.md: no description/);
  }
});

test('pagesProblems: two problems at once', () => {
  const out = pagesProblems(['a.md', 'b.md'], { 'a.md': { description: 'About a.', color: 'red' } });
  assert.equal(out.length, 2);
  assert.ok(out.some((p) => /^b\.md: no entry/.test(p)));
  assert.ok(out.some((p) => /a\.md: unknown key "color"/.test(p)));
});

test('pagesProblems: one entry with an unknown key and no description gives both problems', () => {
  const out = pagesProblems(['a.md'], { 'a.md': { color: 'red' } });
  assert.equal(out.length, 2);
  assert.ok(out.some((p) => /unknown key "color"/.test(p)));
  assert.ok(out.some((p) => /a\.md: no description/.test(p)));
});

// --- preparePages ----------------------------------------------------------------------------

test('preparePages returns file, title and data for each page, in the order of the list', () => {
  withTmp((tmp, root) => {
    const list = ['guide/x.md', 'a.md', 'guide/deep/y.md'];
    makeRoot(
      root,
      { 'a.md': '# Title A\n\nText a.\n', 'guide/x.md': '# Title X\n\n\nText x.\n', 'guide/deep/y.md': '# Title Y: why?\n', 'unlisted.md': '# no\n' },
      list,
    );
    const pages = pagesFor(list);
    const out = preparePages({ root, pages });
    assert.deepEqual(out.map((o) => o.file), list);
    assert.deepEqual(out.map((o) => o.title), ['Title X', 'Title A', 'Title Y: why?']);
    const bodies = ['Text x.\n', 'Text a.\n', ''];
    out.forEach((o, i) => {
      assert.deepEqual(Object.keys(o), ['file', 'title', 'data']);
      assert.ok(Buffer.isBuffer(o.data));
      assert.ok(o.data.equals(copyOf(o.file, o.title, pages[o.file], bodies[i])), `${o.file}: data`);
    });
  });
});

test('preparePages writes and removes nothing: the target does not exist afterwards', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n\nText.\n', 'guide/x.mdx': '# x\n\nText.\n' }, ['a.md', 'guide/x.mdx']);
    const before = listFiles(root);
    assert.ok(!present(targetOf(root)));
    preparePages({ root, pages: pagesFor(['a.md', 'guide/x.mdx']) });
    assert.ok(!present(targetOf(root)), 'the target folder was made');
    assert.deepEqual(listFiles(root), before);
  });
});

test('preparePages leaves an old target alone', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    put(root, 'site/src/content/docs/old/deep.md', 'old\n');
    const before = listFiles(root);
    preparePages({ root, pages: pagesFor(['a.md']) });
    assert.deepEqual(listFiles(root), before);
    assert.equal(readFileSync(join(targetOf(root), 'stale.md'), 'utf8'), 'stale\n');
  });
});

test('preparePages works without the folder site/src/content', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md'], { content: false });
    assert.deepEqual(preparePages({ root, pages: pagesFor(['a.md']) }).map((o) => o.file), ['a.md']);
    assert.ok(!present(join(root, 'site', 'src')));
  });
});

test('preparePages throws one error that lists every problem', () => {
  withTmp((tmp, root) => {
    const list = ['ok.md', 'front.md', 'noh1.md', 'imp.mdx', 'noentry.md', 'nodesc.md'];
    makeRoot(
      root,
      {
        'ok.md': '# ok\n',
        'front.md': '---\ntitle: T\n---\n# T\n',
        'noh1.md': 'text\n',
        'imp.mdx': "# I\n\nimport x from './local.js';\n",
        'noentry.md': '# n\n',
        'nodesc.md': '# n\n',
      },
      list,
    );
    const pages = {
      'ok.md': { description: 'About ok.', color: 'red' },
      'front.md': { description: 'About front.' },
      'noh1.md': { description: 'About noh1.' },
      'imp.mdx': { description: 'About imp.' },
      'nodesc.md': {},
      'extra.md': { description: 'About extra.' },
    };
    let error;
    try {
      preparePages({ root, pages });
    } catch (e) {
      error = e;
    }
    assert.ok(error instanceof Error, 'it must throw');
    const lines = error.message.split('\n');
    assert.equal(lines.length, 7, error.message);
    assert.match(lines[0], /^front\.md: starts with front matter/);
    assert.match(lines[1], /^noh1\.md: the first line of text is not an H1/);
    assert.match(lines[2], /^imp\.mdx:3:/);
    assert.match(lines[3], /noentry\.md: no entry/);
    assert.match(lines[4], /ok\.md: unknown key "color"/);
    assert.match(lines[5], /nodesc\.md: no description/);
    assert.match(lines[6], /extra\.md is not in site\/published\.txt/);
  });
});

test('preparePages refuses a page that is not valid UTF-8 and names it', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'odd.md': Buffer.from([0x23, 0x20, 0xc3, 0x28, 0x0a]) }, ['odd.md']);
    assert.throws(() => preparePages({ root, pages: pagesFor(['odd.md']) }), /^Error: odd\.md: not valid UTF-8$/);
  });
});

test('preparePages: an .mdx page with imports after the title has its imports rewritten and its body starts at the source body', () => {
  withTmp((tmp, root) => {
    const file = 'guide/x.mdx';
    const fig = fromSource(file, join(root, 'site', 'src', 'components', 'Figure.astro'), root);
    const star = fromSource(file, join(root, 'site', 'node_modules', '@astrojs', 'starlight', 'dist', 'components.ts'), root);
    const text = `# Figures here\n\n\nimport Figure from '${fig}';\nimport { Card } from "${star}"\n\nText.\n\n<Figure />\n`;
    makeRoot(root, { [file]: text }, [file]);
    const pages = pagesFor([file]);
    const [out] = preparePages({ root, pages });
    const body =
      `import Figure from '${fromCopy(file, join(root, 'site', 'src', 'components', 'Figure.astro'), root)}';\n` +
      `import { Card } from "${STARLIGHT_COMPONENTS}"\n\nText.\n\n<Figure />\n`;
    assert.equal(out.title, 'Figures here');
    assert.ok(out.data.equals(copyOf(file, 'Figures here', pages[file], body)));
    assert.ok(!out.data.toString('utf8').includes('# Figures here'), 'the H1 is not repeated');
  });
});

// --- links in the pages ----------------------------------------------------------------------

test('preparePages: a relative link to a published page becomes its address on the site', () => {
  withTmp((tmp, root) => {
    const list = ['glossary.md', 'guide/x.md', 'guide/index.md'];
    makeRoot(
      root,
      {
        'glossary.md': '# Glossary\n\nTerms.\n',
        'guide/index.md': '# Guide\n\nTexts.\n',
        'guide/x.md': '# X\n\nSee [the glossary](../glossary.md#term) and [the guide](index.md "Start").\n',
      },
      list,
    );
    const pages = pagesFor(list);
    const out = preparePages({ root, pages });
    const x = out.find((o) => o.file === 'guide/x.md');
    assert.ok(x.data.equals(copyOf('guide/x.md', 'X', pages['guide/x.md'], 'See [the glossary](/glossary/#term) and [the guide](/guide/ "Start").\n')));
  });
});

test('preparePages: a relative link to a file that is not published becomes its address on GitHub', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# A\n\nSee [the notes](notes.md#why) and [the record](decisions/0007-example.md).\n', 'notes.md': '# Notes\n', 'decisions/0007-example.md': '# R\n' }, ['a.md']);
    const pages = pagesFor(['a.md']);
    const [out] = preparePages({ root, pages });
    const body = `See [the notes](${githubUrl('notes.md')}#why) and [the record](${githubUrl('decisions/0007-example.md')}).\n`;
    assert.ok(out.data.equals(copyOf('a.md', 'A', pages['a.md'], body)));
  });
});

test('preparePages: an old-style site path to a published page is unchanged', () => {
  withTmp((tmp, root) => {
    const list = ['a.md', 'glossary.md'];
    makeRoot(root, { 'a.md': '# A\n\nSee [the glossary](/glossary/#term) and [home](/) and [live](/status/).\n', 'glossary.md': '# G\n' }, list);
    const pages = pagesFor(list);
    const [out] = preparePages({ root, pages });
    assert.ok(out.data.equals(copyOf('a.md', 'A', pages['a.md'], 'See [the glossary](/glossary/#term) and [home](/) and [live](/status/).\n')));
  });
});

test('preparePages: links in a code fence and in inline code are not read', () => {
  withTmp((tmp, root) => {
    const body = 'Write `[x](gone.md)` like this:\n\n```md\n[x](gone.md)\n```\n';
    makeRoot(root, { 'a.md': `# A\n\n${body}` }, ['a.md']);
    const pages = pagesFor(['a.md']);
    const [out] = preparePages({ root, pages });
    assert.ok(out.data.equals(copyOf('a.md', 'A', pages['a.md'], body)));
  });
});

test('preparePages: a link to nothing fails with the file and the real line number', () => {
  withTmp((tmp, root) => {
    // line 1 the title, lines 2 and 3 blank, line 4 text, line 5 blank, line 6 the link
    makeRoot(root, { 'guide/x.md': '# X\n\n\nSome text.\n\nSee [it](gone.md#part).\n' }, ['guide/x.md']);
    assert.throws(
      () => preparePages({ root, pages: pagesFor(['guide/x.md']) }),
      (e) => e instanceof Error && e.message === 'docs/guide/x.md: line 6: links to gone.md#part, and nothing is there',
    );
  });
});

test('preparePages: a link on the first line of the body has the number of that line in the file', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# A\n\n\n[x](gone.md)\n' }, ['a.md']);
    assert.throws(
      () => preparePages({ root, pages: pagesFor(['a.md']) }),
      (e) => e.message === 'docs/a.md: line 4: links to gone.md, and nothing is there',
    );
  });
});

test('preparePages: the line number of a link in a CRLF page is the line of the file', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# A\r\n\r\n\r\nText.\r\n[x](gone.md)\r\n' }, ['a.md']);
    assert.throws(
      () => preparePages({ root, pages: pagesFor(['a.md']) }),
      (e) => e.message === 'docs/a.md: line 5: links to gone.md, and nothing is there',
    );
  });
});

test('preparePages: a page that starts with blank lines still gives the line of the file', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '\n\n# A\n\n\n\n[x](gone.md)\n' }, ['a.md']);
    assert.throws(
      () => preparePages({ root, pages: pagesFor(['a.md']) }),
      (e) => e.message === 'docs/a.md: line 7: links to gone.md, and nothing is there',
    );
  });
});

test('preparePages: the other problems of a page are reported with the file and the line', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# A\n\nText.\n\n[ref]: x.md\n\n![p](pic.png)\n\n[t](<x.md>)\n\n<a href="x.md">x</a>\n' }, ['a.md']);
    assert.throws(
      () => preparePages({ root, pages: pagesFor(['a.md']) }),
      (e) =>
        e.message ===
        [
          'docs/a.md: line 5: a reference-style link definition; write the link in the text',
          'docs/a.md: line 7: a picture next to the page is not supported yet',
          'docs/a.md: line 9: a link target in angle brackets',
          'docs/a.md: line 11: a relative address in HTML; write a Markdown link',
        ].join('\n'),
    );
  });
});

test('preparePages: two pages with one problem each are both named in one failure', () => {
  withTmp((tmp, root) => {
    const list = ['ok.md', 'a.md', 'b/c.md'];
    makeRoot(root, { 'ok.md': '# ok\n\nFine.\n', 'a.md': '# A\n\n\n[x](gone.md)\n', 'b/c.md': '# C\n\nText [y](../also-gone.md).\n' }, list);
    let error;
    try {
      preparePages({ root, pages: pagesFor(list) });
    } catch (e) {
      error = e;
    }
    assert.ok(error instanceof Error, 'it must throw');
    assert.equal(
      error.message,
      ['docs/a.md: line 4: links to gone.md, and nothing is there', 'docs/b/c.md: line 3: links to ../also-gone.md, and nothing is there'].join('\n'),
    );
  });
});

test('preparePages: a link problem is reported together with a problem of another kind', () => {
  withTmp((tmp, root) => {
    const list = ['a.md', 'noh1.md'];
    makeRoot(root, { 'a.md': '# A\n\n[x](gone.md)\n', 'noh1.md': 'text\n' }, list);
    let error;
    try {
      preparePages({ root, pages: pagesFor(list) });
    } catch (e) {
      error = e;
    }
    assert.ok(error instanceof Error, 'it must throw');
    const lines = error.message.split('\n');
    assert.equal(lines.length, 2, error.message);
    assert.ok(lines.includes('docs/a.md: line 3: links to gone.md, and nothing is there'));
    assert.ok(lines.some((l) => /^noh1\.md: the first line of text is not an H1/.test(l)));
  });
});

test('syncContent: a link to nothing fails and the old folder stays', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# A\n\n[x](gone.md)\n' }, ['a.md']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    assert.throws(() => syncContent({ root, pages: pagesFor(['a.md']) }), /^Error: docs\/a\.md: line 3: links to gone\.md, and nothing is there$/);
    assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  });
});

test('preparePages: an .mdx page has its imports and its links rewritten', () => {
  withTmp((tmp, root) => {
    const file = 'guide/x.mdx';
    const figure = join(root, 'site', 'src', 'components', 'Figure.astro');
    const star = join(root, 'site', 'node_modules', '@astrojs', 'starlight', 'dist', 'components.ts');
    const text =
      '# T\n\n' +
      `import Figure from '${fromSource(file, figure, root)}';\n` +
      `import { Card } from "${fromSource(file, star, root)}"\n\n` +
      'See [the glossary](../glossary.md#term), [the notes](../notes.md) and [a site path](/glossary/).\n\n<Figure />\n';
    makeRoot(root, { [file]: text, 'glossary.md': '# G\n', 'notes.md': '# N\n' }, [file, 'glossary.md']);
    const pages = pagesFor([file, 'glossary.md']);
    const [out] = preparePages({ root, pages });
    const body =
      `import Figure from '${fromCopy(file, figure, root)}';\n` +
      `import { Card } from "${STARLIGHT_COMPONENTS}"\n\n` +
      `See [the glossary](/glossary/#term), [the notes](${githubUrl('notes.md')}) and [a site path](/glossary/).\n\n<Figure />\n`;
    assert.equal(out.file, file);
    assert.ok(out.data.equals(copyOf(file, 'T', pages[file], body)));
  });
});

test('preparePages: a link to nothing in an .mdx page is reported with its real line', () => {
  withTmp((tmp, root) => {
    const file = 'x.mdx';
    const text = `# T\n\n\nimport Figure from '${fromSource(file, join(root, 'site', 'src', 'components', 'Figure.astro'), root)}';\n\nText [a](gone.mdx).\n`;
    makeRoot(root, { [file]: text }, [file]);
    assert.throws(
      () => preparePages({ root, pages: pagesFor([file]) }),
      (e) => e.message === 'docs/x.mdx: line 6: links to gone.mdx, and nothing is there',
    );
  });
});

// --- the module itself -----------------------------------------------------------------------

test('defaultRoot is the repository root', () => {
  assert.equal(defaultRoot(), REAL_ROOT);
});

test('importing the module creates nothing in the clone', (t) => {
  if (generatedBefore) {
    t.skip('site/src/content/docs already exists in this clone before the test file loads, so the import cannot be told from it');
    return;
  }
  assert.ok(!present(join(defaultRoot(), 'site', 'src', 'content', 'docs')));
});
