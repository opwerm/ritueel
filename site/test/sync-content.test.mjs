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

const { STARLIGHT_COMPONENTS, defaultRoot, rewriteMdxImports, syncContent } = await import('../scripts/sync-content.mjs');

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
    makeRoot(
      root,
      { 'a.md': '# a\n', 'guide/x.md': '# x\n', 'guide/deep/y.md': '# y\n', 'unlisted.md': '# no\n', 'guide/unlisted.md': '# no\n' },
      ['guide/x.md', 'a.md', 'guide/deep/y.md'],
    );
    const got = syncContent({ root });
    assert.deepEqual(got, ['guide/x.md', 'a.md', 'guide/deep/y.md']);
    assert.deepEqual(listFiles(targetOf(root)), ['a.md', 'guide/deep/y.md', 'guide/x.md']);
    assert.equal(readFileSync(join(targetOf(root), 'guide', 'deep', 'y.md'), 'utf8'), '# y\n');
  });
});

test('a .md copy is byte for byte the source, with CRLF and non-ASCII text', () => {
  withTmp((tmp, root) => {
    const crlf = Buffer.from('# T\r\n\r\nline one\r\nline two\r\n', 'utf8');
    const utf8 = Buffer.from('# Grüße\n\nSmörgåsbord — 日本語 ✓\n', 'utf8');
    const odd = Buffer.from([0x23, 0x20, 0xff, 0xfe, 0x0d, 0x0a, 0x00, 0x41]); // not valid UTF-8, no final newline
    const withImport = Buffer.from("import x from './local.js';\n\nText.\n", 'utf8'); // a .md page is never rewritten
    makeRoot(root, { 'crlf.md': crlf, 'utf8.md': utf8, 'odd.md': odd, 'imp.md': withImport }, ['crlf.md', 'utf8.md', 'odd.md', 'imp.md']);
    syncContent({ root });
    for (const [name, data] of [['crlf.md', crlf], ['utf8.md', utf8], ['odd.md', odd], ['imp.md', withImport]]) {
      assert.ok(readFileSync(join(targetOf(root), name)).equals(data), `${name} differs from its source`);
    }
  });
});

test('an empty list gives an empty folder and an empty result', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, []);
    put(root, 'site/src/content/docs/old.md');
    assert.deepEqual(syncContent({ root }), []);
    assert.deepEqual(listFiles(targetOf(root)), []);
  });
});

test('a stale file and a stale empty folder are gone after the run', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md']);
    put(root, 'site/src/content/docs/stale.md');
    put(root, 'site/src/content/docs/old/deep/stale.md');
    mkdirSync(join(targetOf(root), 'empty-old', 'inner'), { recursive: true });
    syncContent({ root });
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
    syncContent({ root });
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
    assert.throws(() => syncContent({ root }), /is missing/);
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
    assert.throws(() => syncContent({ root }), /not a plain folder/);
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
    assert.throws(() => syncContent({ root }), /reached through a link/);
    assert.deepEqual(listFiles(join(tmp, 'other')), ['content/docs/keep.md']);
  });
});

test('guard: a target that is a plain file fails and stays', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md']);
    put(root, 'site/src/content/docs', 'i am a file\n');
    assert.throws(() => syncContent({ root }), /neither a folder nor a link/);
    assert.equal(readFileSync(targetOf(root), 'utf8'), 'i am a file\n');
  });
});

test('a missing target folder is made', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md']);
    assert.ok(!present(targetOf(root)));
    syncContent({ root });
    assert.deepEqual(listFiles(targetOf(root)), ['a.md']);
  });
});

test('a listed file that is not in docs/ fails, names the file, and the stale file stays', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md', 'missing.md']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    assert.throws(() => syncContent({ root }), /missing\.md/);
    assert.equal(readFileSync(join(targetOf(root), 'stale.md'), 'utf8'), 'stale\n');
    assert.ok(!present(join(targetOf(root), 'a.md')));
  });
});

test('a listed file that cannot be read fails, names the file, and the stale file stays', (t) => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'a.md': '# a\n' }, ['a.md', 'gone.md']);
    if (!link(t, join(tmp, 'nowhere.md'), join(root, 'docs', 'gone.md'))) return; // a link to nothing
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    assert.throws(() => syncContent({ root }), /gone\.md/);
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
        'bad/one.mdx': "title\nimport x from './local.js';\n",
        'bad/two.mdx': "import y from '../../site/src/lib/y.mjs';\n",
      },
      ['ok.md', 'bad/one.mdx', 'bad/two.mdx'],
    );
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    let error;
    try {
      syncContent({ root });
    } catch (e) {
      error = e;
    }
    assert.ok(error instanceof Error, 'it must throw');
    assert.match(error.message, /bad\/one\.mdx:2:/);
    assert.match(error.message, /bad\/two\.mdx:1:/);
    assert.equal(error.message.split('\n').length, 2);
    assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  });
});

test('an .mdx page that is not valid UTF-8 fails and names the file', () => {
  withTmp((tmp, root) => {
    makeRoot(root, { 'bad.mdx': Buffer.from([0x23, 0x20, 0xff, 0xfe, 0x0a]) }, ['bad.mdx']);
    put(root, 'site/src/content/docs/stale.md', 'stale\n');
    assert.throws(() => syncContent({ root }), /bad\.mdx: not valid UTF-8/);
    assert.deepEqual(listFiles(targetOf(root)), ['stale.md']);
  });
});

test('an .mdx copy differs from its source only in the import lines', () => {
  withTmp((tmp, root) => {
    const body = (file) =>
      [
        '---',
        'title: T',
        'import: keep',
        '---',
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
    const pages = ['top.mdx', 'guide/x.mdx', 'guide/deep/y.mdx'];
    makeRoot(root, Object.fromEntries(pages.map((p) => [p, body(p)])), pages);
    syncContent({ root });
    for (const file of pages) {
      const src = readFileSync(join(root, 'docs', file), 'utf8').split('\n');
      const copy = readFileSync(join(targetOf(root), file), 'utf8').split('\n');
      assert.equal(copy.length, src.length, file);
      const changed = src.map((line, i) => (line === copy[i] ? -1 : i)).filter((i) => i >= 0);
      assert.deepEqual(changed, [4, 5], `${file}: the changed lines`);
      assert.equal(copy[4], `import Figure from '${fromCopy(file, join(root, 'site', 'src', 'components', 'Figure.astro'), root)}';`);
      assert.equal(copy[5], `import { Card } from "${STARLIGHT_COMPONENTS}"`);
    }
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
