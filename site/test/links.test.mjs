import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, test } from 'node:test';
import { docsHref, resolveLink, rewriteLinks } from '../lib/links.mjs';
import { BRANCH, REPOSITORY, githubUrl } from '../lib/published.mjs';

const BLOB = `${REPOSITORY}/blob/${BRANCH}/`;
const TREE = `${REPOSITORY}/tree/${BRANCH}/`;

// A made-up repository: four published pages, some files of docs/ that are not, a folder with a file in
// it, a picture, and two files outside docs/.
const PUBLISHED = new Set(['index.mdx', 'learn/index.md', 'learn/what-is-a-root.mdx', 'glossary.md']);
const DOCS = [
  ...PUBLISHED,
  'reference/cards.md',
  'reference/index.md',
  'contributing.md',
  'learn/revoke.md',
  'learn/pic.png',
  'learn/notes/one.txt',
  'decisions/0007-example.md',
];
const OUTSIDE_DOCS = ['README.md', 'tools/run.sh'];

let tmp;
let ctx;

const touch = (path) => {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, 'x\n');
};

before(() => {
  tmp = mkdtempSync(join(tmpdir(), 'links-'));
  const root = join(tmp, 'root');
  for (const f of DOCS) touch(join(root, 'docs', f));
  for (const f of OUTSIDE_DOCS) touch(join(root, f));
  ctx = { root, docsRoot: join(root, 'docs'), isPublished: (f) => PUBLISHED.has(f) };
});
after(() => rmSync(tmp, { recursive: true, force: true }));

const SRC = 'learn/index.md';
const link = (href, source = SRC) => resolveLink(href, source, ctx);
const rw = (text, opts, source = SRC) => rewriteLinks(text, source, ctx, opts);
const nothing = (href) => `links to ${href}, and nothing is there`;
const outside = (href) => `links to ${href}, which is outside the repository`;

// --- resolveLink: rule 1, an address that is left alone -------------------------------------------

test('an empty address is unchanged', () => {
  assert.deepEqual(link(''), { href: '' });
});

test('an address that starts with # is unchanged', () => {
  assert.deepEqual(link('#local'), { href: '#local' });
  assert.deepEqual(link('#missing.md'), { href: '#missing.md' });
});

test('an address that starts with // is unchanged', () => {
  assert.deepEqual(link('//example.org/reference/cards/'), { href: '//example.org/reference/cards/' });
});

test('an address with a scheme is unchanged', () => {
  for (const href of ['https://example.org/a/b.md', 'http://example.org/', 'mailto:someone@example.org', 'tel:+100000']) {
    assert.deepEqual(link(href), { href }, href);
  }
});

test('an address with a query is unchanged, a site path and a relative path alike', () => {
  assert.deepEqual(link('/reference/cards/?x=1'), { href: '/reference/cards/?x=1' });
  assert.deepEqual(link('missing.md?x=1'), { href: 'missing.md?x=1' });
  assert.deepEqual(link('../glossary.md?x=1#a'), { href: '../glossary.md?x=1#a' });
});

// --- resolveLink: rule 2, the fragment -------------------------------------------------------------

test('a fragment is kept as written', () => {
  assert.deepEqual(link('../glossary.md#Some-Heading_1'), { href: '/glossary/#Some-Heading_1' });
  assert.deepEqual(link('revoke.md#Why%20Not'), { href: githubUrl('learn/revoke.md') + '#Why%20Not' });
  assert.deepEqual(link('pic.png#x'), { href: `${BLOB}docs/learn/pic.png#x` });
});

// --- resolveLink: rule 3, a site path --------------------------------------------------------------

test('a site path with no file of docs/ behind it is unchanged', () => {
  for (const href of ['/nothing-here/', '/nothing-here/#a', '/status/', '/demo/', '/data/status.json']) {
    assert.deepEqual(link(href), { href }, href);
  }
});

test('a site path to a published page is unchanged', () => {
  for (const href of ['/', '/glossary/', '/glossary/#bundle', '/learn/', '/learn/what-is-a-root/#why']) {
    assert.deepEqual(link(href), { href }, href);
  }
});

test('a site path to an unpublished file becomes the file on GitHub, with the fragment', () => {
  assert.deepEqual(link('/reference/cards/'), { href: githubUrl('reference/cards.md') });
  assert.deepEqual(link('/reference/cards/#every-year'), { href: githubUrl('reference/cards.md') + '#every-year' });
  assert.deepEqual(link('/reference/'), { href: githubUrl('reference/index.md') });
  assert.deepEqual(link('/contributing/#start'), { href: githubUrl('contributing.md') + '#start' });
  assert.deepEqual(link('/decisions/0007-example/'), { href: githubUrl('decisions/0007-example.md') });
});

test('a site path is read the same from every source file', () => {
  for (const source of ['index.mdx', 'learn/index.md', 'decisions/0007-example.md']) {
    assert.deepEqual(link('/reference/cards/', source), { href: githubUrl('reference/cards.md') }, source);
    assert.deepEqual(link('/glossary/', source), { href: '/glossary/' }, source);
  }
});

// --- resolveLink: rule 4a, nothing there -----------------------------------------------------------

test('a relative path to nothing is a problem that names the address as written', () => {
  assert.deepEqual(link('missing.md'), { problem: nothing('missing.md') });
  assert.deepEqual(link('../glossary-gone.md'), { problem: nothing('../glossary-gone.md') });
  assert.deepEqual(link('no/such/folder/'), { problem: nothing('no/such/folder/') });
});

test('the problem of a path to nothing keeps the fragment in the address', () => {
  assert.deepEqual(link('missing.md#frag'), { problem: nothing('missing.md#frag') });
});

// --- resolveLink: rule 4b, a Markdown file of docs/ ------------------------------------------------

test('a relative path to a published page becomes its address, with the fragment', () => {
  assert.deepEqual(link('../glossary.md'), { href: '/glossary/' });
  assert.deepEqual(link('../glossary.md#term'), { href: '/glossary/#term' });
  assert.deepEqual(link('what-is-a-root.mdx#why'), { href: '/learn/what-is-a-root/#why' });
});

test('the index of a folder is the address of the folder, and the root index is /', () => {
  assert.deepEqual(link('index.md'), { href: '/learn/' });
  assert.deepEqual(link('../learn/index.md#a'), { href: '/learn/#a' });
  assert.deepEqual(link('learn/index.md', 'index.mdx'), { href: '/learn/' });
  assert.deepEqual(link('../index.mdx'), { href: '/' });
  assert.deepEqual(link('index.mdx#top', 'glossary.md'), { href: '/#top' });
});

test('a path with . and .. parts is read from the folder of the source file', () => {
  assert.deepEqual(link('./what-is-a-root.mdx'), { href: '/learn/what-is-a-root/' });
  assert.deepEqual(link('../learn/../glossary.md'), { href: '/glossary/' });
  assert.deepEqual(link('learn/./what-is-a-root.mdx', 'index.mdx'), { href: '/learn/what-is-a-root/' });
});

test('a path that climbs out of docs/ and back in still names the file of docs/', () => {
  assert.deepEqual(link('../../docs/glossary.md#a'), { href: '/glossary/#a' });
  assert.deepEqual(link('../../docs/reference/cards.md'), { href: githubUrl('reference/cards.md') });
});

test('a relative path to an unpublished Markdown file becomes the file on GitHub, with the fragment', () => {
  assert.deepEqual(link('revoke.md'), { href: githubUrl('learn/revoke.md') });
  assert.deepEqual(link('revoke.md#why'), { href: githubUrl('learn/revoke.md') + '#why' });
  assert.deepEqual(link('../reference/cards.md'), { href: githubUrl('reference/cards.md') });
  assert.deepEqual(link('../reference/index.md#a'), { href: githubUrl('reference/index.md') + '#a' });
  assert.deepEqual(link('../decisions/0007-example.md#status'), { href: githubUrl('decisions/0007-example.md') + '#status' });
});

// --- resolveLink: rule 4c, any other file ----------------------------------------------------------

test('a file of docs/ that is not Markdown becomes blob on GitHub, from the repository root', () => {
  assert.deepEqual(link('pic.png'), { href: `${BLOB}docs/learn/pic.png` });
  assert.deepEqual(link('notes/one.txt#l2'), { href: `${BLOB}docs/learn/notes/one.txt#l2` });
});

test('a file outside docs/ becomes blob on GitHub, a Markdown file included', () => {
  assert.deepEqual(link('../../README.md'), { href: `${BLOB}README.md` });
  assert.deepEqual(link('../../README.md#top'), { href: `${BLOB}README.md#top` });
  assert.deepEqual(link('../../tools/run.sh'), { href: `${BLOB}tools/run.sh` });
});

// --- resolveLink: rule 4d, a folder ----------------------------------------------------------------

test('a folder becomes tree on GitHub, with no trailing slash', () => {
  assert.deepEqual(link('notes'), { href: `${TREE}docs/learn/notes` });
  assert.deepEqual(link('notes/'), { href: `${TREE}docs/learn/notes` });
  assert.deepEqual(link('../reference/'), { href: `${TREE}docs/reference` });
  assert.deepEqual(link('../../tools/'), { href: `${TREE}tools` });
  assert.deepEqual(link('..'), { href: `${TREE}docs` });
});

test('a folder has no fragment in its address', () => {
  assert.deepEqual(link('notes/#frag'), { href: `${TREE}docs/learn/notes` });
  assert.deepEqual(link('../../tools#frag'), { href: `${TREE}tools` });
});

// --- resolveLink: outside the repository -----------------------------------------------------------

test('a path that leaves the repository root is a problem', () => {
  assert.deepEqual(link('../../../README.md'), { problem: outside('../../../README.md') });
  assert.deepEqual(link('../../../'), { problem: outside('../../../') });
  assert.deepEqual(link('../../../x.md#frag'), { problem: outside('../../../x.md#frag') });
});

test('a path that leaves the repository through a link is a problem', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'links-out-'));
  try {
    const root = join(dir, 'root');
    touch(join(root, 'docs', 'learn', 'index.md'));
    touch(join(dir, 'elsewhere', 'secret.md'));
    try {
      symlinkSync(join(dir, 'elsewhere'), join(root, 'docs', 'escape'));
    } catch (e) {
      t.skip(`this platform cannot make symbolic links (${e.code})`);
      return;
    }
    const c = { root, docsRoot: join(root, 'docs'), isPublished: () => true };
    assert.deepEqual(resolveLink('../escape/secret.md', 'learn/index.md', c), { problem: outside('../escape/secret.md') });
    assert.deepEqual(resolveLink('../escape/', 'learn/index.md', c), { problem: outside('../escape/') });
    assert.deepEqual(resolveLink('index.md', 'learn/index.md', c), { href: '/learn/' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- docsHref (the real repository) ----------------------------------------------------------------

test('docsHref leaves an address that is not a path of the site, and a site path with no file, as written', () => {
  for (const href of ['#top', 'https://example.org/', 'mailto:someone@example.org', '/status/', '/demo/']) {
    assert.equal(docsHref(href), href, href);
  }
});

test('docsHref gives a string: a published page by its relative path becomes its address', () => {
  assert.equal(docsHref('glossary.md#root'), '/glossary/#root');
  assert.equal(docsHref('/glossary/'), '/glossary/');
});

test('docsHref throws "docsHref: <problem>" when the link has a problem', () => {
  assert.throws(
    () => docsHref('no-such-page-here.md#x'),
    (e) => e instanceof Error && e.message === `docsHref: ${nothing('no-such-page-here.md#x')}`,
  );
});

// --- rewriteLinks: what changes --------------------------------------------------------------------

test('an inline link has its target resolved and nothing else changes', () => {
  assert.deepEqual(rw('See [the glossary](../glossary.md#term) now.\n'), {
    text: 'See [the glossary](/glossary/#term) now.\n',
    problems: [],
  });
});

test('text with no link comes back identical, with no problem', () => {
  const text = '# Heading\n\nPlain text, *stress*, a ~tilde~ and a (paren).\n\n- item\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

test('a link that stays as it is comes back identical', () => {
  const text = 'A [site](/glossary/#x), [web](https://example.org/a), [mail](mailto:a@example.org), [here](#top), [q](a.md?x=1).\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

test('a site path to an unpublished file in the text becomes the file on GitHub', () => {
  assert.equal(rw('[cards](/reference/cards/#a)').text, `[cards](${githubUrl('reference/cards.md')}#a)`);
});

test('a title in double quotes, in single quotes and in parentheses is kept', () => {
  assert.equal(rw('[a](../glossary.md "The  title")').text, '[a](/glossary/ "The  title")');
  assert.equal(rw("[a](../glossary.md 'The title')").text, "[a](/glossary/ 'The title')");
  assert.equal(rw('[a](../glossary.md (The title))').text, '[a](/glossary/ (The title))');
  assert.equal(rw('[a](  ../glossary.md#x   "T"  )').text, '[a](  /glossary/#x   "T"  )');
});

test('a title that holds a link-like text is kept as it is', () => {
  const text = '[a](../glossary.md "see [b](missing.md)")';
  assert.deepEqual(rw(text), { text: '[a](/glossary/ "see [b](missing.md)")', problems: [] });
});

test('a label with ] inside inline code is a whole label', () => {
  assert.deepEqual(rw('See [the `a]b` file](../glossary.md) here.'), {
    text: 'See [the `a]b` file](/glossary/) here.',
    problems: [],
  });
});

test('a label with nested brackets and an escaped bracket is a whole label', () => {
  assert.equal(rw('[a [b] c](../glossary.md)').text, '[a [b] c](/glossary/)');
  assert.equal(rw('[a \\] b](../glossary.md)').text, '[a \\] b](/glossary/)');
});

test('a link in a table row is resolved', () => {
  const text = '| Name | Page |\n| --- | --- |\n| root | [the glossary](../glossary.md#root) |\n';
  assert.deepEqual(rw(text), {
    text: '| Name | Page |\n| --- | --- |\n| root | [the glossary](/glossary/#root) |\n',
    problems: [],
  });
});

test('two links on one line are both resolved', () => {
  assert.deepEqual(rw('[a](../glossary.md) and [b](revoke.md#r).'), {
    text: `[a](/glossary/) and [b](${githubUrl('learn/revoke.md')}#r).`,
    problems: [],
  });
});

test('a link in a list item and in a block quote is resolved', () => {
  assert.equal(rw('- [a](../glossary.md)\n  - [b](../glossary.md#x)\n1. [c](../glossary.md)\n').text, '- [a](/glossary/)\n  - [b](/glossary/#x)\n1. [c](/glossary/)\n');
  assert.equal(rw('> quoted [a](../glossary.md)\n> > deeper [b](../glossary.md)\n').text, '> quoted [a](/glossary/)\n> > deeper [b](/glossary/)\n');
});

test('a picture with an address of another host is left alone', () => {
  const text = '![logo](https://example.org/a.png "T") and ![x](//example.org/b.png)\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

test('a link around a picture has its own target resolved', () => {
  assert.deepEqual(rw('[![logo](https://example.org/a.png)](../glossary.md)'), {
    text: '[![logo](https://example.org/a.png)](/glossary/)',
    problems: [],
  });
});

test('emphasis and other text in a label are kept', () => {
  assert.equal(rw('[a **b** _c_ & d](../glossary.md)').text, '[a **b** _c_ & d](/glossary/)');
});

// --- rewriteLinks: line endings --------------------------------------------------------------------

test('CRLF text with nothing to change comes back identical', () => {
  const text = '# T\r\n\r\nA [web](https://example.org/) and `code`.\r\n\r\n```\r\n[x](missing.md)\r\n```\r\n\r\n- [a](/glossary/)\r\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

test('CRLF text keeps its line endings when a link changes', () => {
  assert.deepEqual(rw('One [a](../glossary.md).\r\n\r\nTwo [b](../glossary.md#x)\r\nthree.\r\n'), {
    text: 'One [a](/glossary/).\r\n\r\nTwo [b](/glossary/#x)\r\nthree.\r\n',
    problems: [],
  });
});

test('a text with no end of line at the end, and with a lone CR, keeps its bytes', () => {
  assert.equal(rw('[a](../glossary.md)').text, '[a](/glossary/)');
  assert.equal(rw('a\rb [a](../glossary.md)\n\n').text, 'a\rb [a](/glossary/)\n\n');
});

// --- rewriteLinks: code is left alone --------------------------------------------------------------

test('a backtick fence is left alone', () => {
  const text = 'before\n```md\n[x](missing.md)\n[ref]: missing.md\n<a href="x.md">\n```\nafter\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

test('a tilde fence is left alone', () => {
  const text = '~~~\n[x](missing.md)\n~~~\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

test('a longer fence is not closed by a shorter one, and the text after it is read again', () => {
  const text = '````md\n```\n[x](missing.md)\n```\n````\n[y](../glossary.md)\n';
  assert.deepEqual(rw(text), { text: '````md\n```\n[x](missing.md)\n```\n````\n[y](/glossary/)\n', problems: [] });
});

test('a fence with lines that end in \\r is left alone, and the text after it is read again', () => {
  const text = '```\r\n[x](missing.md)\r\n```\r\n[y](../glossary.md)\r\n~~~~\r\n[z](missing.md)\r\n~~~~\r\n';
  assert.deepEqual(rw(text), { text: '```\r\n[x](missing.md)\r\n```\r\n[y](/glossary/)\r\n~~~~\r\n[z](missing.md)\r\n~~~~\r\n', problems: [] });
});

test('an indented fence and a fence with an info string are left alone', () => {
  const text = '- item\n\n  ```sh title="a"\n  [x](missing.md)\n  ```\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

test('inline code is left alone, with one backtick or more', () => {
  const text = 'Use `[x](missing.md)` and ``a ` [y](missing.md) b`` and ```[z](missing.md)``` here.\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

test('a link next to inline code is still resolved', () => {
  assert.equal(rw('`a` [b](../glossary.md) `c`').text, '`a` [b](/glossary/) `c`');
});

// --- rewriteLinks: problems ------------------------------------------------------------------------

test('a link to nothing is a problem on its line', () => {
  assert.deepEqual(rw('[x](missing.md#frag)\n').problems, [`line 1: ${nothing('missing.md#frag')}`]);
  assert.deepEqual(rw('[x](../../../README.md)\n').problems, [`line 1: ${outside('../../../README.md')}`]);
});

test('a reference-style link definition is a problem', () => {
  const sentence = 'line 1: a reference-style link definition; write the link in the text';
  assert.deepEqual(rw('[ref]: ../glossary.md\n').problems, [sentence]);
  assert.deepEqual(rw('   [Ref Two]: <../glossary.md> "T"\n').problems, [sentence]);
});

test('a footnote definition is not a problem', () => {
  const text = 'A claim.[^1]\n\n[^1]: The note, with [a link](../glossary.md).\n';
  assert.deepEqual(rw(text), { text: 'A claim.[^1]\n\n[^1]: The note, with [a link](/glossary/).\n', problems: [] });
});

test('a target in angle brackets is a problem', () => {
  assert.deepEqual(rw('[x](<../glossary.md>)\n').problems, ['line 1: a link target in angle brackets']);
  assert.deepEqual(rw('[x](<../my file.md> "T")\n').problems, ['line 1: a link target in angle brackets']);
});

test('a picture next to the page is a problem, a site path included', () => {
  const sentence = 'line 1: a picture next to the page is not supported yet';
  assert.deepEqual(rw('![logo](pic.png)\n').problems, [sentence]);
  assert.deepEqual(rw('![logo](../learn/pic.png "T")\n').problems, [sentence]);
  assert.deepEqual(rw('![logo](/img/a.png)\n').problems, [sentence]);
});

test('a relative address in HTML is a problem', () => {
  const sentence = 'a relative address in HTML; write a Markdown link';
  assert.deepEqual(rw('<a href="../glossary.md">x</a>\n').problems, [`line 1: ${sentence}`]);
  assert.deepEqual(rw("<img src='pic.png' alt=\"\">\n").problems, [`line 1: ${sentence}`]);
  assert.deepEqual(rw('<Figure src="pic.png" />\n').problems, [`line 1: ${sentence}`]);
  assert.deepEqual(rw('<a class="x" href="glossary.md#a">x</a>\n').problems, [`line 1: ${sentence}`]);
});

test('an address in HTML that starts with /, # or a scheme is left alone', () => {
  const text = '<a href="/learn/">a</a> <a href="#top">b</a> <a href="https://example.org/x">c</a> <img src="/img/a.png"> <a href=\'mailto:a@example.org\'>d</a>\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

test('an HTML comment is skipped', () => {
  const text = 'a\n<!-- <a href="missing.md">x</a> [y](missing.md) -->\nb\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

test('HTML in a fence and in inline code is left alone', () => {
  const text = 'Write `<a href="x.md">` or\n\n```html\n<img src="pic.png">\n```\n';
  assert.deepEqual(rw(text), { text, problems: [] });
});

// --- rewriteLinks: line numbers --------------------------------------------------------------------

test('the first line of the text is line 1 by default', () => {
  assert.deepEqual(rw('[a](missing.md)\nplain\n\n[b](gone.md)\n').problems, [`line 1: ${nothing('missing.md')}`, `line 4: ${nothing('gone.md')}`]);
});

test('firstLine gives the number of the first line of the text', () => {
  const text = '[a](missing.md)\nplain\n\n[b](gone.md)\n';
  assert.deepEqual(rw(text, { firstLine: 7 }).problems, [`line 7: ${nothing('missing.md')}`, `line 10: ${nothing('gone.md')}`]);
  assert.deepEqual(rw(text, { firstLine: 1 }).problems, rw(text).problems);
});

test('firstLine does not change the text that comes back', () => {
  const text = 'a [b](../glossary.md)\n';
  assert.equal(rw(text, { firstLine: 7 }).text, rw(text).text);
});

test('a link after a fenced block has the line after the fence', () => {
  const text = 'a\n```\n[x](missing.md)\n\n[y](missing.md)\n```\n[z](gone.md)\n';
  assert.deepEqual(rw(text).problems, [`line 7: ${nothing('gone.md')}`]);
  assert.deepEqual(rw(text, { firstLine: 7 }).problems, [`line 13: ${nothing('gone.md')}`]);
});

test('a problem after two fenced blocks is counted from the start of the text', () => {
  const text = '```\na\n```\nb\n~~~\nc\n~~~\n[x](gone.md)\n';
  assert.deepEqual(rw(text).problems, [`line 8: ${nothing('gone.md')}`]);
});

test('a label that spans two lines has the line where the link starts', () => {
  assert.deepEqual(rw('intro\n\n[first part\nsecond part](missing.md)\n').problems, [`line 3: ${nothing('missing.md')}`]);
  assert.deepEqual(rw('intro\n\n[first part\nsecond part](../glossary.md)\n').text, 'intro\n\n[first part\nsecond part](/glossary/)\n');
});

test('a link that starts on a line after a label of two lines is counted from its own line', () => {
  assert.deepEqual(rw('[a\nb](../glossary.md) then\n[c](missing.md)\n').problems, [`line 3: ${nothing('missing.md')}`]);
});

test('an HTML tag that spans lines has the line where the tag starts', () => {
  assert.deepEqual(rw('x\n<a\n  class="y"\n  href="../glossary.md">z</a>\n').problems, ['line 2: a relative address in HTML; write a Markdown link']);
});

test('a definition has the line of its own', () => {
  assert.deepEqual(rw('text\n\n[ref]: x.md\n').problems, ['line 3: a reference-style link definition; write the link in the text']);
});

test('two problems on different lines come in the order of the document', () => {
  const text = '[ref]: x.md\n[a](gone.md)\n\ntext <img src="pic.png">\n\n- [b](<x.md>)\n';
  assert.deepEqual(rw(text).problems, [
    'line 1: a reference-style link definition; write the link in the text',
    `line 2: ${nothing('gone.md')}`,
    'line 4: a relative address in HTML; write a Markdown link',
    'line 6: a link target in angle brackets',
  ]);
});

test('problems before and after a fence come in the order of the document, with firstLine', () => {
  const text = '[a](one.md)\n```\ncode\n```\n[b](two.md)\n';
  assert.deepEqual(rw(text, { firstLine: 7 }).problems, [`line 7: ${nothing('one.md')}`, `line 11: ${nothing('two.md')}`]);
});

test('two problems on one line are both reported, left to right', () => {
  assert.deepEqual(rw('[a](one.md) [b](two.md)\n').problems, [`line 1: ${nothing('one.md')}`, `line 1: ${nothing('two.md')}`]);
});

test('lines of a CRLF text are counted by \\n', () => {
  assert.deepEqual(rw('a\r\n\r\n[x](missing.md)\r\n').problems, [`line 3: ${nothing('missing.md')}`]);
});

test('a good link before a bad one is not reported', () => {
  assert.deepEqual(rw('[a](../glossary.md)\n[b](missing.md)\n').problems, [`line 2: ${nothing('missing.md')}`]);
});
