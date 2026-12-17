// Sentence length of a page: which sentences of the running text are too long. Plain Node, no
// dependency, no file access: check-writing.mjs and the tests import it.
//
// The writing rule is a sentence of about 20 words and never more than 25. This file finds the
// sentences of a page and counts their words. It reads the running text only: front matter, code,
// headings, tables, MDX imports, tags on a line of their own, link definitions and the "Sources"
// section are left out. It is a measure, not a parser: a rare Markdown shape may split a little
// wrong, and the check only reports.
import { stepFence } from './links.mjs';

/** A sentence with more words than this is reported. */
export const LIMIT = 25;
/** A sentence of TARGET + 1 to LIMIT words is counted as "near". */
export const TARGET = 20;

// Joins the lines of a block, so the line of each sentence can be found after the text is cleaned.
const LINE_MARK = '\u{E000}';

// A link target: no spaces, round brackets balanced once, or <angle brackets>; then an optional title.
const TARGET_PART = String.raw`\(\s*(?:<[^>]*>|(?:[^()\s]|\([^()]*\))*)(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)`;
const IMAGE = new RegExp(String.raw`!\[([^\]]*)\]${TARGET_PART}`, 'g');
const LINK = new RegExp(String.raw`\[((?:[^\[\]]|\[[^\]]*\])*)\]${TARGET_PART}`, 'g');
const WORD_CHAR = String.raw`\p{L}\p{N}`;

// Inline code becomes this word. A sentence can start with code, so the splitter marks it.
const CODE_WORD = 'code';
const CODE_MARK = '\u{E001}';

function toPlain(markdown, codeWord) {
  let s = String(markdown);
  s = s.replace(/(`+)[\s\S]*?[^`]\1(?!`)/g, codeWord);
  s = s.replace(IMAGE, '$1');
  s = s.replace(LINK, '$1');
  s = s.replace(/\[([^\]]+)\]\[[^\]]*\]/g, '$1'); // reference-style link
  s = s.replace(/\[\^[^\]]*\]/g, ''); // footnote mark
  s = s.replace(/<((?:https?:\/\/|mailto:)[^>\s]*)>/g, '$1'); // autolink
  s = s.replace(/<br\s*\/?>/gi, ' ');
  // Tags are removed until none is left: one pass can leave a tag that two pieces form ("<<b>i>").
  let before;
  do {
    before = s;
    s = s.replace(/<\/?[A-Za-z][^>]*>/g, '');
  } while (s !== before);
  s = s.replace(/\*\*|~~/g, '');
  // A single * or _ (or a double __) at the edge of a word is emphasis; one inside a word is text.
  s = s.replace(new RegExp(String.raw`(?<![${WORD_CHAR}])[*_]+|[*_]+(?![${WORD_CHAR}])`, 'gu'), '');
  s = s.replace(/\\([\\`*_[\]()#<>~|])/g, '$1');
  return s.replace(/\s+/g, ' ').trim();
}

/** One block of inline Markdown as plain text: links and pictures give their text, code gives the word "code". */
export function plainText(markdown) {
  return toPlain(markdown, CODE_WORD);
}

/** The number of words of a plain text: a token counts when it holds a letter or a digit. */
export function countWords(plain) {
  return plain.split(/\s+/).filter((token) => /[\p{L}\p{N}]/u.test(token)).length;
}

// Where a sentence ends. A run of end marks and the closers right after it, with white space or
// the end of the block next. Then:
//   - A run of full stops only, with no closing quote after it, ends the sentence. The exception is
//     a word that is an abbreviation (ABBREVIATIONS).
//   - A run with "?" or "!", or with a closing quote after it, ends the sentence only when the next
//     character opens one: an upper-case letter, a digit, an opening quote or bracket, a code span,
//     or the project's own name, which is written in lower case.
const ABBREVIATIONS = new Set(['e.g.', 'i.e.', 'etc.', 'vs.', 'cf.']);
const SENTENCE_END = /([.?!]+)(["'”’)\]]*)/g;
const QUOTE = /["'”’]/;
const OPENS_SENTENCE = /^(?:[\p{Lu}\p{N}"'“‘(\[\u{E001}]|ritueel(?![\p{L}\p{N}]))/u;

// The [start, end) ranges of the sentences of one clean block.
function splitBlock(clean) {
  const ranges = [];
  let start = 0;
  for (const m of clean.matchAll(SENTENCE_END)) {
    const end = m.index + m[0].length;
    const rest = clean.slice(end);
    if (rest !== '' && !/^\s/.test(rest)) continue;
    const next = rest.trimStart();
    const plain = /^\.+$/.test(m[1]) && !QUOTE.test(m[2]);
    if (plain) {
      const wordStart = clean.slice(0, end).search(/\S+$/);
      const word = clean.slice(wordStart, end).toLowerCase().replace(/^["'“‘([]+/, '').replace(/["'”’)\]]+$/, '');
      if (ABBREVIATIONS.has(word)) continue;
    } else if (next !== '' && !OPENS_SENTENCE.test(next)) {
      continue;
    }
    ranges.push([start, end]);
    start = end;
  }
  if (clean.slice(start).trim() !== '') ranges.push([start, clean.length]);
  return ranges;
}

// A block of text lines: [{ line, text }] -> its sentences.
function blockSentences(parts, out) {
  const raw = parts.map((p) => p.text).join(` ${LINE_MARK} `);
  const segments = toPlain(raw, CODE_MARK + CODE_WORD)
    .split(LINE_MARK)
    .map((text, i) => ({ line: parts[Math.min(i, parts.length - 1)].line, text: text.trim() }))
    .filter((seg) => seg.text !== '');
  let clean = '';
  const starts = [];
  for (const seg of segments) {
    if (clean !== '') clean += ' ';
    starts.push({ at: clean.length, line: seg.line });
    clean += seg.text;
  }
  for (const [from, to] of splitBlock(clean)) {
    const text = clean.slice(from, to).replaceAll(CODE_MARK, '').trim();
    const words = countWords(text);
    if (words === 0) continue;
    const at = from + (clean.slice(from, to).length - clean.slice(from, to).trimStart().length);
    let line = starts[0].line;
    for (const s of starts) if (s.at <= at) line = s.line;
    out.push({ line, words, text });
  }
}

const HEADING = /^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$/;
const RULE = /^([-*_])(?:[ \t]*\1){2,}$/;
const DEFINITION = /^ {0,3}\[(?!\^)[^\]]+\]:\s*\S/;
const ITEM = /^\s*(?:[-*+]|\d+[.)])[ \t]+(.*)$/;
const ONLY_TAGS = /^(?:<[^>]*>\s*)+$/; // a line that holds only tags

/** The sentences of a whole page, in order: [{ line, words, text }]. `line` is where the sentence starts (1-based). */
export function sentences(text) {
  const lines = text.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));
  const out = [];
  let block = null; // { quote, parts }
  const flush = () => {
    if (block) blockSentences(block.parts, out);
    block = null;
  };

  let i = 0;
  if (lines[0] === '---') {
    const close = lines.indexOf('---', 1);
    if (close > 0) i = close + 1; // no closing line: it is only a rule
  }
  let fence = null;
  let sources = 0; // the level of the "Sources" heading we are in, or 0
  let esm = false; // inside an MDX import or export block
  for (; i < lines.length; i++) {
    const step = stepFence(fence, lines[i]);
    fence = step.fence;
    if (step.inCode) {
      flush();
      continue;
    }
    const heading = HEADING.exec(lines[i]);
    if (heading) {
      flush();
      const level = heading[1].length;
      if (sources && level <= sources) sources = 0;
      if (!sources && heading[2].trim() === 'Sources') sources = level;
      continue;
    }
    if (sources) continue;

    let s = lines[i];
    let quote = false;
    const mark = /^\s*(?:>[ \t]?)+/.exec(s);
    if (mark) {
      quote = true;
      s = s.slice(mark[0].length);
    }
    const trimmed = s.trim();
    // An MDX import or export is code up to the next blank line.
    if (trimmed === '') esm = false;
    else if (!quote && /^(?:import|export) /.test(s)) esm = true;
    if (esm) {
      flush();
      continue;
    }
    if (
      trimmed === '' ||
      trimmed.startsWith('|') ||
      trimmed.startsWith(':::') || // an admonition: the opening line holds its label, the closing line nothing
      trimmed.startsWith('{') || // an MDX expression or comment
      RULE.test(trimmed) ||
      (trimmed.startsWith('<!--') && trimmed.endsWith('-->')) ||
      ONLY_TAGS.test(trimmed) ||
      DEFINITION.test(s)
    ) {
      flush();
      continue;
    }

    const item = ITEM.exec(s);
    if (item) flush();
    const body = item ? item[1].replace(/^\[[ xX]\][ \t]+/, '').trim() : trimmed;
    if (block && block.quote !== quote) flush();
    if (!block) block = { quote, parts: [] };
    block.parts.push({ line: i + 1, text: body });
  }
  flush();
  return out;
}

/** The measure of a whole page: how many sentences and words, the long sentences, and how many are "near". */
export function measure(text) {
  const all = sentences(text);
  return {
    sentences: all.length,
    words: all.reduce((sum, s) => sum + s.words, 0),
    long: all.filter((s) => s.words > LIMIT),
    near: all.filter((s) => s.words > TARGET && s.words <= LIMIT).length,
  };
}
