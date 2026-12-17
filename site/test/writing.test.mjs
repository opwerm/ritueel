import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { LIMIT, TARGET, countWords, measure, plainText, sentences } from '../lib/writing.mjs';

const SCRIPT = fileURLToPath(new URL('../scripts/check-writing.mjs', import.meta.url));

// One sentence of n short words: "Key key key." for n = 3.
const words = (n) => `${Array.from({ length: n }, (_, i) => (i === 0 ? 'Key' : 'key')).join(' ')}.`;
const page = (...lines) => lines.join('\n');
const texts = (markdown) => sentences(markdown).map((s) => s.text);

// --- the limits -------------------------------------------------------------------------------------

test('the limit is 25 words and the target is 20', () => {
  assert.equal(LIMIT, 25);
  assert.equal(TARGET, 20);
});

// --- countWords -------------------------------------------------------------------------------------

test('countWords counts plain words', () => {
  assert.equal(countWords('a card holds one key'), 5);
  assert.equal(countWords('  one   two\tthree\nfour '), 4);
});

test('countWords does not count a token with no letter or digit', () => {
  assert.equal(countWords('a - b – c — d → e'), 5);
  assert.equal(countWords('- – — →'), 0);
  assert.equal(countWords('key 2 ... 7'), 3);
});

test('countWords counts one-screen and a/b as one word each', () => {
  assert.equal(countWords('one-screen'), 1);
  assert.equal(countWords('a/b'), 1);
  assert.equal(countWords('a one-screen page with a/b'), 5);
});

test('countWords gives 0 for an empty string', () => {
  assert.equal(countWords(''), 0);
});

// --- plainText --------------------------------------------------------------------------------------

test('plainText turns a link into its text', () => {
  assert.equal(plainText('See [the page](../page.md) now.'), 'See the page now.');
});

test('plainText reads a link target with one pair of round brackets', () => {
  assert.equal(plainText('See [the page](https://example.org/a_(b)) now.'), 'See the page now.');
});

test('plainText reads a link target with a title', () => {
  assert.equal(plainText('See [the page](page.md "The title") now.'), 'See the page now.');
  assert.equal(plainText("See [the page](page.md 'The title') now."), 'See the page now.');
});

test('plainText turns a picture into its alt text', () => {
  assert.equal(plainText('A ![red key](key.png) here.'), 'A red key here.');
});

test('plainText turns inline code into the word code', () => {
  assert.equal(plainText('Run `ls -l` now.'), 'Run code now.');
  assert.equal(plainText('Run ``a ` b`` now.'), 'Run code now.');
});

test('plainText removes the marks of bold, emphasis and strike-through', () => {
  assert.equal(plainText('**bold**'), 'bold');
  assert.equal(plainText('*em*'), 'em');
  assert.equal(plainText('_em_'), 'em');
  assert.equal(plainText('~~x~~'), 'x');
  assert.equal(plainText('**bold** and *em* and _em_ and ~~x~~'), 'bold and em and em and x');
});

test('plainText keeps snake_case as it is', () => {
  assert.equal(plainText('the snake_case name'), 'the snake_case name');
  assert.equal(plainText('a_b_c'), 'a_b_c');
});

test('plainText cuts an inline tag and keeps the text inside it', () => {
  assert.equal(plainText('a <b>bold</b> word'), 'a bold word');
  assert.equal(plainText('Use <Figure name="x" /> here'), 'Use here');
});

test('plainText cuts a tag that two pieces form, such as <<b>i>', () => {
  assert.equal(plainText('a <<b>i> b'), 'a b');
  assert.equal(plainText('a <<b>/i> b'), 'a b');
  assert.equal(plainText('a <<<b>i>b> c'), 'a c');
});

test('plainText turns <br> into a space', () => {
  assert.equal(plainText('one<br>two'), 'one two');
  assert.equal(plainText('one<br/>two'), 'one two');
});

test('plainText keeps the address of an autolink', () => {
  assert.equal(plainText('See <https://example.org/a> now.'), 'See https://example.org/a now.');
});

test('plainText collapses white space', () => {
  assert.equal(plainText('  a \t b\n\n c  '), 'a b c');
});

// --- sentences: what is left out --------------------------------------------------------------------

test('front matter at line 1 is left out', () => {
  assert.deepEqual(sentences(page('---', 'title: A page about keys.', '---', 'A key is a key.')), [{ line: 4, words: 5, text: 'A key is a key.' }]);
});

test('a --- at line 1 with no closing line is not front matter', () => {
  assert.deepEqual(sentences(page('---', 'Text here.', 'More text.')), [
    { line: 2, words: 2, text: 'Text here.' },
    { line: 3, words: 2, text: 'More text.' },
  ]);
});

test('a backtick fence is left out', () => {
  assert.deepEqual(texts(page('Before the fence.', '', '```', 'Code with words. And more.', '```', '', 'After the fence.')), ['Before the fence.', 'After the fence.']);
});

test('a tilde fence is left out', () => {
  assert.deepEqual(texts(page('Before the fence.', '~~~', 'Code with words. And more.', '~~~', 'After the fence.')), ['Before the fence.', 'After the fence.']);
});

test('headings are left out', () => {
  assert.deepEqual(texts(page('# A title with words.', '', '## Another heading here.', '', 'Body text.')), ['Body text.']);
});

test('table rows are left out', () => {
  assert.deepEqual(texts(page('| Key | Card words. |', '| --- | --- |', '| one | two words. |', '', 'Body text.')), ['Body text.']);
});

test('horizontal rules are left out', () => {
  assert.deepEqual(texts(page('Before.', '', '---', '', '***', '', '___', '', '- - -', '', 'After.')), ['Before.', 'After.']);
});

test('an MDX import line is left out', () => {
  assert.deepEqual(texts(page('import Figure from "../figure.astro";', '', 'Body text.')), ['Body text.']);
});

test('a multi-line MDX export block is left out up to the next blank line', () => {
  assert.deepEqual(texts(page('export const meta = {', '  title: "A page about keys. Really.",', '};', '', 'Body text.')), ['Body text.']);
});

test('a one-line HTML comment is left out', () => {
  assert.deepEqual(texts(page('<!-- A note about keys. Only for authors. -->', '', 'Body text.')), ['Body text.']);
});

test('a line that is only a tag is left out and the text between such lines is counted', () => {
  assert.deepEqual(sentences(page('<Figure name="x">', 'A caption of three words.', '</Figure>')), [{ line: 2, words: 5, text: 'A caption of three words.' }]);
});

test('a line made only of several tags is left out and splits the paragraph there', () => {
  for (const tags of ['<div class="note">', '<a> <b>', '</div>']) {
    const found = sentences(page('First words here', tags, 'Second words here'));
    assert.deepEqual(found, [
      { line: 1, words: 3, text: 'First words here' },
      { line: 3, words: 3, text: 'Second words here' },
    ]);
  }
  assert.deepEqual(sentences(page('<div class="note">', '<a> <b>')), []);
});

test('a line that starts with a tag but also holds words is counted', () => {
  assert.deepEqual(sentences('<b>Bold words here.</b>'), [{ line: 1, words: 3, text: 'Bold words here.' }]);
  assert.deepEqual(sentences('<b>Bold</b> words here.'), [{ line: 1, words: 3, text: 'Bold words here.' }]);
});

test('ordinary inline tags do not change the words of a sentence', () => {
  const tagged = sentences('A <b>word</b> in <span class="x">plain</span> text here.');
  const bare = sentences('A word in plain text here.');
  assert.deepEqual(tagged, bare);
  assert.equal(tagged[0].words, 6);
});

test('a tag that two pieces form leaves no tag text in the sentence', () => {
  const found = sentences('Key <<b>i> key <<b>/i> key.');
  assert.deepEqual(found, [{ line: 1, words: 3, text: 'Key key key.' }]);
  assert.equal(measure('Key <<b>i> key <<b>/i> key.').words, 3);
});

test('a link definition is left out', () => {
  assert.deepEqual(texts(page('[key]: https://example.org/key', 'Body text.')), ['Body text.']);
});

test('a line that starts with ::: is left out and the text inside is counted', () => {
  assert.deepEqual(texts(page(':::note Careful here.', 'Inside the box.', ':::')), ['Inside the box.']);
});

test('a Sources section is left out up to the next heading of the same level', () => {
  const md = page('Before.', '', '## Sources', '', 'Hidden one.', '', '### A sub-heading', '', 'Hidden two.', '', '## Next', '', 'Shown again.');
  assert.deepEqual(texts(md), ['Before.', 'Shown again.']);
});

test('a Sources section is left out up to the next heading of a higher level', () => {
  const md = page('Before.', '', '### Sources', '', 'Hidden one.', '', '#### A sub-heading', '', 'Hidden two.', '', '## Other', '', 'Shown again.');
  assert.deepEqual(texts(md), ['Before.', 'Shown again.']);
});

test('a heading Sources of trust is not a Sources section', () => {
  assert.deepEqual(texts(page('## Sources of trust', '', 'A counted sentence.')), ['A counted sentence.']);
});

// --- sentences: blocks and lines --------------------------------------------------------------------

test('a paragraph over three lines is one block', () => {
  assert.deepEqual(sentences(page('A key is on the card', 'and the card is in the box', 'and the box is closed.')), [
    { line: 1, words: 18, text: 'A key is on the card and the card is in the box and the box is closed.' },
  ]);
});

test('the line of a sentence is the line where it starts', () => {
  assert.deepEqual(sentences(page('# Title', '', 'First line has words.', 'Second line starts a sentence', 'and goes on.')), [
    { line: 3, words: 4, text: 'First line has words.' },
    { line: 4, words: 8, text: 'Second line starts a sentence and goes on.' },
  ]);
});

test('each list item is its own block, whatever its marker', () => {
  const found = sentences(page('- one item here', '* two item here', '+ three item here', '1. four item here', '2) five item here'));
  assert.deepEqual(
    found.map((s) => s.text),
    ['one item here', 'two item here', 'three item here', 'four item here', 'five item here'],
  );
  assert.deepEqual(
    found.map((s) => s.line),
    [1, 2, 3, 4, 5],
  );
});

test('an indented continuation line belongs to its item', () => {
  assert.deepEqual(sentences(page('- first part of the item', '  and the rest of it.', '- second item.')), [
    { line: 1, words: 10, text: 'first part of the item and the rest of it.' },
    { line: 3, words: 2, text: 'second item.' },
  ]);
});

test('a task box is cut from a list item', () => {
  assert.deepEqual(texts(page('- [ ] open task here', '- [x] done task here')), ['open task here', 'done task here']);
});

test('a block quote is its own block and loses its >', () => {
  assert.deepEqual(sentences(page('Plain without mark', '> Quoted without mark', 'Plain again without mark')), [
    { line: 1, words: 3, text: 'Plain without mark' },
    { line: 2, words: 3, text: 'Quoted without mark' },
    { line: 3, words: 4, text: 'Plain again without mark' },
  ]);
});

test('CRLF line ends give the same sentences as LF', () => {
  const lf = page(
    '---',
    'title: Keys.',
    '---',
    '# Heading',
    '',
    'First sentence here. Second one follows',
    'on the next line.',
    '',
    '- item one here',
    '- [x] item two.',
    '',
    '```',
    'code. more.',
    '```',
    '',
    '> A quote here.',
  );
  const expected = ['First sentence here.', 'Second one follows on the next line.', 'item one here', 'item two.', 'A quote here.'];
  assert.deepEqual(texts(lf), expected);
  assert.deepEqual(sentences(lf.replaceAll('\n', '\r\n')), sentences(lf));
});

// --- sentences: where a sentence ends ---------------------------------------------------------------

test('a full stop, ? or ! followed by an upper-case word ends a sentence', () => {
  assert.deepEqual(texts('It is new. It is old! Is it done? Yes.'), ['It is new.', 'It is old!', 'Is it done?', 'Yes.']);
});

test('a closing bracket after the mark stays with the sentence', () => {
  assert.deepEqual(texts('(It is new.) Next one here.'), ['(It is new.)', 'Next one here.']);
  assert.deepEqual(texts('A question (is it new?) Then an answer.'), ['A question (is it new?)', 'Then an answer.']);
  assert.deepEqual(texts('A list [of keys.] Then a card.'), ['A list [of keys.]', 'Then a card.']);
});

test('a full stop followed by a lower-case word ends the sentence too', () => {
  assert.deepEqual(texts('It is new. ritueel writes it.'), ['It is new.', 'ritueel writes it.']);
  assert.deepEqual(texts('See the page. sluis is a tool.'), ['See the page.', 'sluis is a tool.']);
});

test('a full stop after e.g., i.e., etc., vs. or cf. does not end a sentence', () => {
  for (const abbreviation of ['e.g.', 'i.e.', 'etc.', 'vs.', 'cf.', 'E.g.']) {
    const text = `Keep one key ${abbreviation} A card is fine.`;
    assert.equal(sentences(text).length, 1, abbreviation);
  }
});

test('a full stop after a word that is not an abbreviation ends the sentence', () => {
  assert.deepEqual(texts('The answer is no. The key is gone.'), ['The answer is no.', 'The key is gone.']);
});

test('a ? or ! followed by a lower-case word does not end the sentence', () => {
  assert.equal(sentences('Is it new? yes it is.').length, 1);
  assert.equal(sentences('Stop! then go.').length, 1);
});

test('a mark with a closing quote followed by a lower-case word does not end the sentence', () => {
  assert.deepEqual(texts('A site asks "is it you?" without a name.'), ['A site asks "is it you?" without a name.']);
  assert.deepEqual(texts('He said "no." then left.'), ['He said "no." then left.']);
});

test('a ? followed by the name ritueel in lower case ends the sentence', () => {
  assert.deepEqual(texts('Is it new? ritueel says so.'), ['Is it new?', 'ritueel says so.']);
});

test('a ? followed by inline code ends the sentence', () => {
  assert.deepEqual(texts('Is it new? `ritueel` says so.'), ['Is it new?', 'code says so.']);
});

test('a full stop inside a number or an address does not end a sentence', () => {
  assert.deepEqual(texts('It is version 5.2.6 now.'), ['It is version 5.2.6 now.']);
  assert.deepEqual(texts('See example.org/a.b for it.'), ['See example.org/a.b for it.']);
});

test('a colon and a semicolon do not end a sentence', () => {
  assert.deepEqual(texts('First part: second part; third part.'), ['First part: second part; third part.']);
});

test('a block with no end mark is one sentence', () => {
  assert.deepEqual(sentences('Just a line with no mark'), [{ line: 1, words: 6, text: 'Just a line with no mark' }]);
});

test('a block of only marks gives no sentence', () => {
  assert.deepEqual(sentences('...'), []);
  assert.deepEqual(sentences('*'), []);
});

test('a sentence that starts with inline code holds the word code and no invisible character', () => {
  const found = sentences('`ritueel` writes the page.');
  assert.equal(found.length, 1);
  assert.equal(found[0].text, 'code writes the page.');
  assert.equal(found[0].words, 4);
  assert.match(found[0].text, /^[\x20-\x7E]*$/);
});

// --- measure ----------------------------------------------------------------------------------------

test('measure counts sentences, words, near and long', () => {
  const m = measure([words(20), words(21), words(25), words(26)].join('\n\n'));
  assert.equal(m.sentences, 4);
  assert.equal(m.words, 20 + 21 + 25 + 26);
  assert.equal(m.near, 2);
  assert.deepEqual(m.long, [{ line: 7, words: 26, text: words(26) }]);
});

test('measure of an empty page is all zeros', () => {
  assert.deepEqual(measure(''), { sentences: 0, words: 0, long: [], near: 0 });
});

// --- the script -------------------------------------------------------------------------------------

const run = (...args) => spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8' });

const EIGHT = 'A card holds one key and the key';
const LONG_SENTENCE = `${EIGHT} opens one box on the page near the door of the old room that you can find soon.`;

let dir;
let longPage;
let shortPage;

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'writing-'));
  longPage = join(dir, 'long.md');
  shortPage = join(dir, 'short.md');
  writeFileSync(longPage, `# A page\n\n${LONG_SENTENCE}\n`);
  writeFileSync(shortPage, '# A page\n\nA card holds one key. The key opens one box.\n');
});
after(() => rmSync(dir, { recursive: true, force: true }));

test('the made-up long sentence has 26 words', () => {
  assert.equal(countWords(LONG_SENTENCE), 26);
});

test('the script with no argument exits 0 and ends with the totals line', () => {
  const r = run();
  assert.equal(r.status, 0, r.stderr);
  const lines = r.stdout.trimEnd().split('\n');
  assert.match(lines.at(-1), /^check-writing: \d+ pages, \d+ sentences, \d+ over 25 words, \d+ of 21 to 25, 1 page exempt$/);
});

test('the script with no argument prints the exempt page with (exempt) and lists none of its sentences', () => {
  const lines = run().stdout.trimEnd().split('\n');
  const exempt = lines.filter((l) => l.startsWith('docs/reference/hand-off-contract.md: '));
  assert.equal(exempt.length, 1);
  assert.ok(exempt[0].endsWith(' (exempt)'), exempt[0]);
  assert.deepEqual(
    lines.filter((l) => /^docs\/reference\/hand-off-contract\.md:\d/.test(l)),
    [],
  );
});

test('the script exits 2 with one line on stderr for an unknown option', () => {
  const r = run('--nope');
  assert.equal(r.status, 2);
  assert.equal(r.stderr.trimEnd().split('\n').length, 1, r.stderr);
  assert.ok(r.stderr.trim() !== '');
});

test('the script exits 2 for a file that does not exist', () => {
  const r = run(join(dir, 'missing.md'));
  assert.equal(r.status, 2);
  assert.ok(r.stderr.trim() !== '');
});

test('the script exits 0 for a long sentence without --strict', () => {
  assert.equal(run(longPage).status, 0);
});

test('the script exits 1 for a long sentence with --strict', () => {
  assert.equal(run('--strict', longPage).status, 1);
});

test('the script prints the line, the word count and the first eight words of a long sentence', () => {
  const r = run(longPage);
  const line = r.stdout.split('\n').find((l) => l.includes(':3: 26 words: '));
  assert.ok(line, r.stdout);
  const m = /^(.*):3: 26 words: (.*)$/.exec(line);
  assert.ok(m[1].endsWith('long.md'), m[1]);
  assert.equal(m[2], `${EIGHT} …`);
});

test('the script exits 0 for short sentences with --strict', () => {
  const r = run('--strict', shortPage);
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
