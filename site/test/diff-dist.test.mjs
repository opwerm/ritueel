import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { MIN_FILES, compareTrees, excerpt, globToRegExp, listFiles, main, report } from '../scripts/diff-dist.mjs';

// The tests build small trees of files in a temporary folder and compare them. Every expected number,
// path and line is written out here. Nothing depends on the clock, on timing or on the machine.

const MARKERS = /\[warn\]|\[error\]|warning:/i;

// Run fn with a fresh temporary folder and remove the folder afterwards.
function scratch(fn) {
  const root = mkdtempSync(join(tmpdir(), 'diff-dist-'));
  try {
    return fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

// Write { 'relative/path': content } below dir.
function put(dir, files) {
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(dir, ...rel.split('/'));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
}

// n small files that are the same in both trees, so that a tree passes the minimum.
function filler(dir, n) {
  for (let i = 0; i < n; i++) put(dir, { [`filler/f${String(i).padStart(3, '0')}.txt`]: `filler ${i}\n` });
}

// <root>/base and <root>/head, each with its own filler count and files; fn gets { root, base, head }.
function withTrees({ base = {}, head = {}, baseFiller = 30, headFiller = 30 } = {}, fn) {
  return scratch((root) => {
    const b = join(root, 'base');
    const h = join(root, 'head');
    mkdirSync(b);
    mkdirSync(h);
    filler(b, baseFiller);
    filler(h, headFiller);
    put(b, base);
    put(h, head);
    return fn({ root, base: b, head: h });
  });
}

// main writes straight to process.stdout and process.stderr (synchronously), so the test replaces
// their write methods for the duration of the call and puts them back afterwards.
function run(argv) {
  const out = [];
  const err = [];
  const writeOut = process.stdout.write;
  const writeErr = process.stderr.write;
  process.stdout.write = (chunk) => { out.push(String(chunk)); return true; };
  process.stderr.write = (chunk) => { err.push(String(chunk)); return true; };
  let code;
  try {
    code = main(argv);
  } finally {
    process.stdout.write = writeOut;
    process.stderr.write = writeErr;
  }
  return { code, stdout: out.join(''), stderr: err.join('') };
}

test('the minimum is 30 files', () => {
  assert.equal(MIN_FILES, 30);
});

// ---- listFiles

test('listFiles gives relative paths with "/", sorted by code unit, and no empty folders', () => {
  scratch((root) => {
    put(root, { 'b.txt': '1', 'a.txt': '1', 'A.txt': '1', 'a/z.txt': '1', 'a-b.txt': '1', 'deep/er/x.txt': '1' });
    mkdirSync(join(root, 'empty'));
    assert.deepEqual(listFiles(root), ['A.txt', 'a-b.txt', 'a.txt', 'a/z.txt', 'b.txt', 'deep/er/x.txt']);
  });
});

test('listFiles refuses a link: it would not say what it compared', (t) => {
  scratch((root) => {
    put(root, { 'real.txt': '1' });
    try {
      symlinkSync(join(root, 'real.txt'), join(root, 'link.txt'));
    } catch {
      t.skip('this machine does not allow links');
      return;
    }
    assert.throws(() => listFiles(root), /link\.txt is neither a file nor a folder/);
  });
});

// ---- equal trees

test('two equal trees: nothing changed, added or removed; exit 0 and "identical (32 files)"', () => {
  const files = { 'index.html': '<p>Hello</p>', 'a/b.css': 'p{color:red}' };
  withTrees({ base: files, head: files }, ({ base, head }) => {
    const r = compareTrees(base, head);
    assert.equal(r.same, true);
    assert.deepEqual(r.changed, []);
    assert.deepEqual(r.added, []);
    assert.deepEqual(r.removed, []);
    assert.deepEqual(r.ignored, []);
    assert.equal(r.total, 32);
    const out = run([base, head]);
    assert.equal(out.code, 0);
    assert.equal(out.stdout, 'built output: identical (32 files)\n');
    assert.equal(out.stderr, '');
  });
});

test('trees of exactly 30 files are enough', () => {
  withTrees({}, ({ base, head }) => {
    const out = run([base, head]);
    assert.equal(out.code, 0);
    assert.equal(out.stdout, 'built output: identical (30 files)\n');
  });
});

// ---- different trees

test('one changed page, one added file, one removed file: sorted lists, exit 1, counted header', () => {
  withTrees({
    base: {
      'pki/index.html': '<p>v1</p>', 'about/index.html': '<p>same</p>', 'learn/index.html': '<p>old</p>',
      'gone-c.txt': 'c', 'gone-a.txt': 'a', 'gone-b.txt': 'b',
    },
    head: {
      'pki/index.html': '<p>v2</p>', 'about/index.html': '<p>same</p>', 'learn/index.html': '<p>newer</p>',
      'new-a.txt': 'n',
    },
  }, ({ base, head }) => {
    const r = compareTrees(base, head);
    assert.equal(r.same, false);
    // pki changes with the same size (v1 to v2), learn with another size: both count.
    assert.deepEqual(r.changed, ['learn/index.html', 'pki/index.html']);
    assert.deepEqual(r.added, ['new-a.txt']);
    assert.deepEqual(r.removed, ['gone-a.txt', 'gone-b.txt', 'gone-c.txt']);
    assert.equal(r.total, 37);
    const out = run([base, head]);
    assert.equal(out.code, 1);
    assert.equal(out.stdout.split('\n')[0], 'built output: 2 changed, 1 added, 3 removed (37 files compared)');
    assert.ok(out.stdout.includes('- `new-a.txt` (1 bytes)\n'), out.stdout);
    assert.ok(out.stdout.includes('- `gone-b.txt` (1 bytes)\n'), out.stdout);
    assert.ok(out.stdout.includes('  - v1\n  + v2\n'), out.stdout);
    assert.ok(out.stdout.includes('  - old\n  + newer\n'), out.stdout);
    assert.equal(out.stderr, '');
  });
});

test('a file with the same bytes under another name is one added and one removed', () => {
  withTrees({ base: { 'old-name.txt': 'same bytes' }, head: { 'new-name.txt': 'same bytes' } }, ({ base, head }) => {
    const r = compareTrees(base, head);
    assert.deepEqual(r.added, ['new-name.txt']);
    assert.deepEqual(r.removed, ['old-name.txt']);
    assert.deepEqual(r.changed, []);
  });
});

// ---- cannot judge: exit 2

test('fewer than 30 files in the base: exit 2, nothing printed, no report file', () => {
  withTrees({ baseFiller: 29, headFiller: 30 }, ({ root, base, head }) => {
    const file = join(root, 'out', 'report.md');
    const out = run([base, head, '--report', file]);
    assert.equal(out.code, 2);
    assert.equal(out.stdout, '');
    assert.match(out.stderr, /^diff-dist: the base folder .* has 29 files after --ignore \(29 before\); fewer than 30 proves nothing\n$/);
    assert.equal(existsSync(file), false);
  });
});

test('fewer than 30 files in the head: exit 2', () => {
  withTrees({ baseFiller: 30, headFiller: 29 }, ({ base, head }) => {
    const out = run([base, head]);
    assert.equal(out.code, 2);
    assert.equal(out.stdout, '');
    assert.match(out.stderr, /the head folder .* has 29 files after --ignore \(29 before\); fewer than 30 proves nothing/);
  });
});

test('a missing folder: exit 2', () => {
  withTrees({}, ({ root, base, head }) => {
    const missing = join(root, 'no-such-folder');
    const a = run([missing, head]);
    assert.equal(a.code, 2);
    assert.equal(a.stdout, '');
    assert.match(a.stderr, /the base folder .*no-such-folder is not a folder; build the site first/);
    const b = run([base, missing]);
    assert.equal(b.code, 2);
    assert.match(b.stderr, /the head folder .*no-such-folder is not a folder/);
  });
});

test('a file given where a folder is expected: exit 2', () => {
  withTrees({ base: { 'plain.txt': 'x' } }, ({ base, head }) => {
    const out = run([join(base, 'plain.txt'), head]);
    assert.equal(out.code, 2);
    assert.match(out.stderr, /is not a folder/);
  });
});

test('a link in a tree: exit 2 and "could not judge"', (t) => {
  withTrees({}, ({ base, head }) => {
    try {
      symlinkSync(join(head, 'filler', 'f000.txt'), join(head, 'link.txt'));
    } catch {
      t.skip('this machine does not allow links');
      return;
    }
    const out = run([base, head]);
    assert.equal(out.code, 2);
    assert.equal(out.stdout, '');
    assert.match(out.stderr, /diff-dist: could not judge: link\.txt is neither a file nor a folder/);
  });
});

test('wrong arguments: exit 2, a message and the usage on standard error, nothing on standard output', () => {
  const cases = [
    [[], /give exactly two folders/],
    [['only-one'], /give exactly two folders/],
    [['a', 'b', 'c'], /give exactly two folders/],
    [['a', 'b', '--bogus'], /unknown option --bogus/],
    [['a', 'b', '--report'], /--report needs a value/],
    [['a', 'b', '--ignore'], /--ignore needs a value/],
    [['a', 'b', '--ignore', '--report', 'r.md'], /--ignore needs a value/],
    [['a', 'b', '--report', 'r1.md', '--report', 'r2.md'], /--report may be given once/],
  ];
  for (const [argv, message] of cases) {
    const out = run(argv);
    assert.equal(out.code, 2, argv.join(' '));
    assert.equal(out.stdout, '', argv.join(' '));
    assert.match(out.stderr, message, argv.join(' '));
    assert.match(out.stderr, /usage: site\/scripts\/diff-dist\.mjs <base-dist> <head-dist>/, argv.join(' '));
  }
});

// ---- --ignore

const IGNORE_BASE = {
  'x.map': '1', 'deep/y.map': '1', 'pagefind/a.js': '1', 'pagefind/deep/b.js': '1', 'app.js': '1', 'keep.txt': '1', 'gone.map': '1',
};
const IGNORE_HEAD = {
  'x.map': '2', 'deep/y.map': '2', 'pagefind/a.js': '2', 'pagefind/deep/b.js': '2', 'app.js': '2', 'keep.txt': '2', 'only-head.map': '2',
};

test('--ignore: a "*" does not cross "/"', () => {
  withTrees({ base: IGNORE_BASE, head: IGNORE_HEAD, baseFiller: 0, headFiller: 0 }, ({ base, head }) => {
    const r = compareTrees(base, head, { ignore: ['*.map'] });
    // x.map (both sides), gone.map (base only) and only-head.map (head only) are left out; deep/y.map is not.
    assert.deepEqual(r.ignored, [{ pattern: '*.map', count: 3 }]);
    assert.deepEqual(r.changed, ['app.js', 'deep/y.map', 'keep.txt', 'pagefind/a.js', 'pagefind/deep/b.js']);
    assert.deepEqual(r.added, []);
    assert.deepEqual(r.removed, []);
    assert.equal(r.total, 5);
  });
});

test('--ignore: a "**" crosses "/"; an ignored path is left out on both sides and counted', () => {
  withTrees({ base: IGNORE_BASE, head: IGNORE_HEAD, baseFiller: 0, headFiller: 0 }, ({ base, head }) => {
    const r = compareTrees(base, head, { ignore: ['**/*.map'] });
    assert.deepEqual(r.ignored, [{ pattern: '**/*.map', count: 4 }]);
    assert.deepEqual(r.changed, ['app.js', 'keep.txt', 'pagefind/a.js', 'pagefind/deep/b.js']);
    assert.deepEqual(r.added, []);
    assert.deepEqual(r.removed, []);
    assert.equal(r.total, 4);
  });
});

test('--ignore: a file counts for the first pattern that matches it; the patterns may repeat', () => {
  withTrees({ base: IGNORE_BASE, head: IGNORE_HEAD, baseFiller: 0, headFiller: 0 }, ({ base, head }) => {
    const r = compareTrees(base, head, { ignore: ['pagefind/**', '**/*.js'] });
    assert.deepEqual(r.ignored, [{ pattern: 'pagefind/**', count: 2 }, { pattern: '**/*.js', count: 1 }]);
    assert.deepEqual(r.changed, ['deep/y.map', 'keep.txt', 'x.map']);
    assert.deepEqual(r.added, ['only-head.map']);
    assert.deepEqual(r.removed, ['gone.map']);
    assert.equal(r.total, 5);
  });
});

test('--ignore: "pagefind/*" leaves out one level only', () => {
  withTrees({ base: IGNORE_BASE, head: IGNORE_HEAD, baseFiller: 0, headFiller: 0 }, ({ base, head }) => {
    const r = compareTrees(base, head, { ignore: ['pagefind/*'] });
    assert.deepEqual(r.ignored, [{ pattern: 'pagefind/*', count: 1 }]);
    assert.ok(r.changed.includes('pagefind/deep/b.js'));
    assert.ok(!r.changed.includes('pagefind/a.js'));
  });
});

test('--ignore on the command line: the report says what was left out, and the result is the same', () => {
  const same = { 'a.html': '<p>x</p>' };
  withTrees({
    base: { ...same, 'one.map': 'base', 'deep/two.map': 'base' },
    head: { ...same, 'one.map': 'head', 'deep/two.map': 'head', 'three.map': 'head' },
  }, ({ base, head }) => {
    const plain = run([base, head]);
    assert.equal(plain.code, 1);
    assert.equal(plain.stdout.split('\n')[0], 'built output: 2 changed, 1 added, 0 removed (34 files compared)');
    const out = run([base, head, '--ignore', '**/*.map', '--ignore', 'nothing/**']);
    assert.equal(out.code, 0);
    assert.equal(out.stdout, [
      'built output: identical (31 files)',
      '',
      'Left out by --ignore:',
      '- `**/*.map`: 3 files',
      '- `nothing/**`: 0 files',
      '',
    ].join('\n'));
  });
});

test('--ignore down to fewer than 30 files: exit 2, and the message says both counts', () => {
  withTrees({ base: { 'a.map': '1', 'b.map': '1' }, head: { 'a.map': '1', 'b.map': '1' } }, ({ base, head }) => {
    // 32 files in each tree, 2 ignored: 30 are left, so it still judges.
    assert.equal(run([base, head, '--ignore', '**/*.map']).code, 0);
    // 32 files, 3 ignored: 29 are left.
    const out = run([base, head, '--ignore', '**/*.map', '--ignore', 'filler/f000.txt']);
    assert.equal(out.code, 2);
    assert.equal(out.stdout, '');
    assert.match(out.stderr, /the base folder .* has 29 files after --ignore \(32 before\); fewer than 30 proves nothing/);
    // The whole filler folder ignored.
    assert.equal(run([base, head, '--ignore', 'filler/**']).code, 2);
  });
});

// ---- globToRegExp

test('globToRegExp: anchored at both ends, a dot is a dot, "*" stays in one folder', () => {
  const star = globToRegExp('*.map');
  assert.equal(star.test('a.map'), true);
  assert.equal(star.test('.map'), true);
  assert.equal(star.test('dir/a.map'), false);
  assert.equal(star.test('a.mapx'), false);
  assert.equal(star.test('xa.map.y'), false);
  const dot = globToRegExp('a.b');
  assert.equal(dot.test('a.b'), true);
  assert.equal(dot.test('axb'), false);
  assert.equal(dot.test('xa.b'), false);
  assert.equal(dot.test('a.bx'), false);
});

test('globToRegExp: "**" crosses folders; "**/" is any folders or none', () => {
  const deep = globToRegExp('**/*.map');
  for (const p of ['a.map', 'd/a.map', 'd/e/a.map']) assert.equal(deep.test(p), true, p);
  for (const p of ['a.mapx', 'd/a.txt']) assert.equal(deep.test(p), false, p);
  const folder = globToRegExp('pagefind/**');
  for (const p of ['pagefind/x', 'pagefind/a/b']) assert.equal(folder.test(p), true, p);
  for (const p of ['xpagefind/x', 'a/pagefind/x']) assert.equal(folder.test(p), false, p);
  const middle = globToRegExp('a/**/b');
  for (const p of ['a/b', 'a/x/b', 'a/x/y/b']) assert.equal(middle.test(p), true, p);
  for (const p of ['a/xb', 'ab', 'a/x/bb']) assert.equal(middle.test(p), false, p);
  assert.equal(globToRegExp('**').test('a/b/c'), true);
});

test('globToRegExp: other characters of a regular expression are literal', () => {
  const re = globToRegExp('a+b(1)[x]$^|{2}?');
  assert.equal(re.test('a+b(1)[x]$^|{2}?'), true);
  assert.equal(re.test('aab1x'), false);
});

// ---- excerpt

test('excerpt: a minified one-line HTML that differs in one tag shows only the tokens that differ', () => {
  const base = '<html><body><h1>Title</h1><p>Hello</p><footer>End</footer></body></html>';
  const head = '<html><body><h1>Title</h1><p>Howdy</p><footer>End</footer></body></html>';
  assert.equal(excerpt(base, head), '- Hello\n+ Howdy\n... 0 base tokens and 0 head tokens not shown');
  const link = excerpt('<main><a href="/x">go</a><p>same</p></main>', '<main><a href="/y">go</a><p>same</p></main>');
  assert.equal(link, '- <a href="/x">\n+ <a href="/y">\n... 0 base tokens and 0 head tokens not shown');
});

test('excerpt: an added tag has "+" lines only, a removed one "-" lines only', () => {
  assert.equal(
    excerpt('<ul><li>1</li></ul>', '<ul><li>1</li><li>2</li></ul>'),
    '+ <li>\n+ 2\n+ </li>\n... 0 base tokens and 0 head tokens not shown',
  );
  assert.equal(
    excerpt('<ul><li>1</li><li>2</li></ul>', '<ul><li>1</li></ul>'),
    '- <li>\n- 2\n- </li>\n... 0 base tokens and 0 head tokens not shown',
  );
});

test('excerpt: a long one-line text that differs far from the start shows the place on both lines', () => {
  const base = `${'a'.repeat(500)}X${'b'.repeat(500)}`;
  const head = `${'a'.repeat(500)}Y${'b'.repeat(500)}`;
  // The cut starts 60 characters before the first difference and is 200 characters long.
  const cut = (letter) => `…${'a'.repeat(60)}${letter}${'b'.repeat(139)}…`;
  assert.equal(excerpt(base, head), `- ${cut('X')}\n+ ${cut('Y')}\n... 0 base tokens and 0 head tokens not shown`);
});

test('excerpt: a long text that differs at its start is cut from the start, with a mark at the end only', () => {
  const out = excerpt(`X${'a'.repeat(300)}`, `Y${'a'.repeat(300)}`);
  assert.equal(out, `- X${'a'.repeat(199)}…\n+ Y${'a'.repeat(199)}…\n... 0 base tokens and 0 head tokens not shown`);
});

test('excerpt: a long token with no partner is cut from its start', () => {
  const out = excerpt('<ul><li>1</li></ul>', `<ul><li>1</li><li>${'z'.repeat(300)}</li></ul>`);
  assert.equal(out, `+ <li>\n+ ${'z'.repeat(200)}…\n+ </li>\n... 0 base tokens and 0 head tokens not shown`);
});

test('excerpt: at most 20 tokens a side, and the last line counts the rest', () => {
  const base = Array.from({ length: 25 }, (_, i) => `a${i + 1}`).join('\n');
  const head = Array.from({ length: 22 }, (_, i) => `b${i + 1}`).join('\n');
  const lines = excerpt(base, head).split('\n');
  assert.equal(lines.length, 41);
  assert.equal(lines[0], '- a1');
  assert.equal(lines[19], '- a20');
  assert.equal(lines[20], '+ b1');
  assert.equal(lines[39], '+ b20');
  assert.equal(lines[40], '... 5 base tokens and 2 head tokens not shown');
});

test('excerpt: exactly 20 tokens a side are all shown', () => {
  const base = Array.from({ length: 20 }, (_, i) => `a${i + 1}`).join('\n');
  const head = Array.from({ length: 20 }, (_, i) => `b${i + 1}`).join('\n');
  const lines = excerpt(base, head).split('\n');
  assert.equal(lines.length, 41);
  assert.equal(lines[40], '... 0 base tokens and 0 head tokens not shown');
});

test('excerpt: equal texts, or texts that differ only in line breaks, say so', () => {
  const none = '(no token differs: only line breaks or empty lines changed)';
  assert.equal(excerpt('<p>x</p>', '<p>x</p>'), none);
  assert.equal(excerpt('a\nb', 'a\n\nb'), none);
  assert.equal(excerpt('', ''), none);
});

test('excerpt: a carriage return is written out as \\r', () => {
  assert.equal(excerpt('one\r\ntwo', 'one\ntwo'), '- one\\r\n+ one\n... 0 base tokens and 0 head tokens not shown');
});

// ---- report

test('report: the whole text of a small result', () => {
  withTrees({
    base: { 'index.html': '<p>Hello</p>', 'gone.txt': 'abc' },
    head: { 'index.html': '<p>Howdy!</p>', 'new.txt': 'abcd' },
  }, ({ base, head }) => {
    const text = report(compareTrees(base, head), base, head);
    assert.equal(text, [
      'built output: 1 changed, 1 added, 1 removed (33 files compared)',
      '',
      '## Added (1)',
      '',
      '- `new.txt` (4 bytes)',
      '',
      '## Removed (1)',
      '',
      '- `gone.txt` (3 bytes)',
      '',
      '## Changed (1)',
      '',
      '- `index.html`: base 12 bytes, head 13 bytes',
      '  ```',
      '  - Hello',
      '  + Howdy!',
      '  ... 0 base tokens and 0 head tokens not shown',
      '  ```',
      '',
    ].join('\n'));
  });
});

test('report: without the folders the lists hold the paths only, and an empty list says "none"', () => {
  const result = { same: false, changed: ['a.html'], added: ['b.txt'], removed: [], total: 3 };
  assert.equal(report(result), [
    'built output: 1 changed, 1 added, 0 removed (3 files compared)',
    '',
    '## Added (1)',
    '',
    '- `b.txt`',
    '',
    '## Removed (0)',
    '',
    'none',
    '',
    '## Changed (1)',
    '',
    '- `a.html`',
    '',
  ].join('\n'));
});

test('report: the files left out by --ignore, "file" for one and "files" for the others', () => {
  const result = {
    same: true, changed: [], added: [], removed: [], total: 5,
    ignored: [{ pattern: '**/*.map', count: 2 }, { pattern: 'a/*', count: 1 }],
  };
  assert.equal(report(result), [
    'built output: identical (5 files)',
    '',
    'Left out by --ignore:',
    '- `**/*.map`: 2 files',
    '- `a/*`: 1 file',
    '',
  ].join('\n'));
});

test('report: a changed binary file has both sizes and short hashes, and no excerpt', () => {
  // The extension decides, not the content. sha256 of "abc" starts with ba7816bf8f01 and sha256 of
  // "hello" with 2cf24dba5fb0 (both are the well known test vectors).
  withTrees({ base: { 'img/logo.png': 'abc' }, head: { 'img/logo.png': 'hello' } }, ({ base, head }) => {
    const text = report(compareTrees(base, head), base, head);
    assert.ok(
      text.includes('- `img/logo.png`: base 3 bytes (sha256 ba7816bf8f01), head 5 bytes (sha256 2cf24dba5fb0)\n'),
      text,
    );
    assert.ok(!text.includes('```'), text);
    assert.ok(!text.includes('tokens not shown'), text);
  });
});

test('report: bytes that are not text in a .png: no excerpt, hashes of the real bytes', () => {
  const a = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe, 0x01]);
  const b = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe, 0x02, 0x03]);
  const short = (buf) => createHash('sha256').update(buf).digest('hex').slice(0, 12);
  withTrees({ base: { 'p.png': a }, head: { 'p.png': b } }, ({ base, head }) => {
    const text = report(compareTrees(base, head), base, head);
    assert.ok(text.includes(`- \`p.png\`: base 8 bytes (sha256 ${short(a)}), head 9 bytes (sha256 ${short(b)})\n`), text);
    assert.ok(!text.includes('```'), text);
    assert.ok(!text.includes('�'), text);
  });
});

test('report: only the first 20 changed text files get an excerpt; a binary file does not use one up', () => {
  const base = { 'a.png': 'abc' };
  const head = { 'a.png': 'hello' };
  for (let i = 1; i <= 22; i++) {
    const name = `c${String(i).padStart(2, '0')}.txt`;
    base[name] = 'one';
    head[name] = 'two';
  }
  withTrees({ base, head, baseFiller: 0, headFiller: 0 }, ({ base: b, head: h }) => {
    const text = report(compareTrees(b, h), b, h);
    const lines = text.split('\n');
    assert.equal(lines.filter((l) => l === '  ```').length, 40, 'twenty fenced excerpts');
    assert.equal(lines.filter((l) => l === '  - one').length, 20);
    assert.ok(text.includes('- `c20.txt`: base 3 bytes, head 3 bytes\n  ```\n  - one\n  + two\n'), text);
    assert.ok(text.includes('- `c21.txt`: base 3 bytes, head 3 bytes\n- `c22.txt`: base 3 bytes, head 3 bytes\n'), text);
    assert.equal(
      lines[lines.length - 2],
      'Excerpts are shown for the first 20 changed text files; 2 more have the path and the sizes only.',
    );
  });
});

test('report: 20 changed text files are all shown, with no note about the cap', () => {
  const base = {};
  const head = {};
  for (let i = 1; i <= 20; i++) {
    const name = `c${String(i).padStart(2, '0')}.txt`;
    base[name] = 'one';
    head[name] = 'two';
  }
  withTrees({ base, head, baseFiller: 0, headFiller: 0 }, ({ base: b, head: h }) => {
    const text = report(compareTrees(b, h), b, h);
    assert.equal(text.split('\n').filter((l) => l === '  ```').length, 40);
    assert.ok(!text.includes('Excerpts are shown for the first'), text);
  });
});

test('report: a text that holds a run of backticks gets a longer fence', () => {
  withTrees({ base: { 'doc.txt': 'a```b' }, head: { 'doc.txt': 'a```c' } }, ({ base, head }) => {
    const lines = report(compareTrees(base, head), base, head).split('\n');
    assert.equal(lines.filter((l) => l === '  ````').length, 2);
    assert.ok(lines.includes('  - a```b'));
    assert.ok(lines.includes('  + a```c'));
  });
});

test('report: text files are told by extension (any case) and by the name _headers', () => {
  withTrees({
    base: { 'UPPER.HTML': '<p>a</p>', '_headers': '/x\n  A: 1\n', 'site.webmanifest': '{"a":1}', 'data.bin': 'a' },
    head: { 'UPPER.HTML': '<p>b</p>', '_headers': '/x\n  A: 2\n', 'site.webmanifest': '{"a":2}', 'data.bin': 'b' },
  }, ({ base, head }) => {
    const text = report(compareTrees(base, head), base, head);
    assert.ok(text.includes('- `UPPER.HTML`: base 8 bytes, head 8 bytes\n  ```\n  - a\n  + b\n'), text);
    assert.ok(text.includes('- `_headers`: base 10 bytes, head 10 bytes\n  ```\n  -   A: 1\n  +   A: 2\n'), text);
    assert.ok(text.includes('- `site.webmanifest`: base 7 bytes, head 7 bytes\n  ```\n'), text);
    assert.ok(text.includes('- `data.bin`: base 1 bytes (sha256 ca978112ca1b), head 1 bytes (sha256 3e23e8160039)\n'), text);
  });
});

// ---- --report <file>

test('--report <file>: the file holds the text that is printed, in a folder that did not exist', () => {
  withTrees({ base: { 'index.html': '<p>one</p>' }, head: { 'index.html': '<p>two</p>' } }, ({ root, base, head }) => {
    const file = join(root, 'out', 'nested', 'report.md');
    const out = run([base, head, '--report', file]);
    assert.equal(out.code, 1);
    assert.equal(out.stdout.split('\n')[0], 'built output: 1 changed, 0 added, 0 removed (31 files compared)');
    assert.equal(readFileSync(file, 'utf8'), out.stdout);
  });
});

test('--report <file>: also written when the trees are identical', () => {
  withTrees({ baseFiller: 31, headFiller: 31 }, ({ root, base, head }) => {
    const file = join(root, 'report.md');
    const out = run([head, base, '--report', file, '--ignore', 'filler/f000.txt']);
    assert.equal(out.code, 0);
    assert.equal(readFileSync(file, 'utf8'), 'built output: identical (30 files)\n\nLeft out by --ignore:\n- `filler/f000.txt`: 1 file\n');
    assert.equal(out.stdout, readFileSync(file, 'utf8'));
  });
});

// ---- the build log scanner

// The test names avoid the markers themselves: the runner prints them into the same build log.
test('no printed line holds a marker of the log scanner, also when a page says so', () => {
  withTrees({
    base: { 'page.html': 'old: [warn] disk', '[warn].txt': 'one', 'gone-[error].txt': 'x' },
    head: { 'page.html': 'new: [ERROR] Warning: disk', '[warn].txt': 'two' },
  }, ({ root, base, head }) => {
    const file = join(root, 'report.md');
    const out = run([base, head, '--report', file, '--ignore', '**/warning:*']);
    assert.equal(out.code, 1);
    for (const line of out.stdout.split('\n')) assert.ok(!MARKERS.test(line), line);
    for (const line of readFileSync(file, 'utf8').split('\n')) assert.ok(!MARKERS.test(line), line);
    // The words are still there, with a space inside.
    assert.ok(out.stdout.includes('  - old: [ warn ] disk\n'), out.stdout);
    assert.ok(out.stdout.includes('  + new: [ ERROR ] Warning : disk\n'), out.stdout);
    assert.ok(out.stdout.includes('- `[ warn ].txt`: base 3 bytes, head 3 bytes\n'), out.stdout);
    assert.ok(out.stdout.includes('- `gone-[ error ].txt` (1 bytes)\n'), out.stdout);
    assert.ok(out.stdout.includes('- `**/warning :*`: 0 files\n'), out.stdout);
  });
});

test('report: the markers are kept out of a result given to it directly', () => {
  const text = report({ same: false, changed: ['a-[WARN].html'], added: [], removed: [], total: 1 });
  assert.ok(!MARKERS.test(text), text);
  assert.ok(text.includes('- `a-[ WARN ].html`\n'), text);
});

test('messages on standard error never hold the markers either', () => {
  withTrees({}, ({ root, head }) => {
    const out = run([join(root, 'no [error] here'), head]);
    assert.equal(out.code, 2);
    assert.ok(!MARKERS.test(out.stderr), out.stderr);
    assert.match(out.stderr, /no \[ error \] here is not a folder/);
    const bad = run(['a', 'b', '--warning:']);
    assert.equal(bad.code, 2);
    assert.ok(!MARKERS.test(bad.stderr), bad.stderr);
    assert.match(bad.stderr, /unknown option --warning :/);
  });
});
