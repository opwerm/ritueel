// The picture files of docs/figures/ (runs in `just site-lint`, no build needed): each is what
// site/scripts/write-figures.mjs makes today, each stands alone, and each is placed on a page of
// docs/ with a text for a reader who does not see it.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { figures } from '../figures/index.mjs';
import { repoRoot } from '../lib/published.mjs';
import { figureFiles, placedFigures, standalone } from '../scripts/write-figures.mjs';

const root = repoRoot();
const placed = placedFigures(root);
const names = [...new Set(placed.map((p) => p.name))].sort();

test('docs/figures/ holds the figures that the pages place, and nothing else', () => {
  assert.ok(names.length > 0, 'no page of docs/ places a picture of docs/figures/');
  for (const p of placed) assert.ok(figures[p.name], `docs/${p.page}:${p.line}: no figure named "${p.name}"`);
  assert.deepEqual(figureFiles(root), names.map((n) => `${n}.svg`));
});

test('every committed picture is what the script makes: after a change run site/scripts/write-figures.mjs', () => {
  for (const name of names) {
    const file = `docs/figures/${name}.svg`;
    assert.ok(readFileSync(join(root, file), 'utf8') === standalone(figures[name]), `${file} is out of date: run site/scripts/write-figures.mjs`);
  }
});

test('a picture stands alone: its own colours, a light ground, nothing from outside, well-formed XML', () => {
  for (const name of names) {
    const svg = standalone(figures[name]);
    assert.ok(/<rect width="\d+" height="\d+" rx="8" fill="#ffffff"\/>/.test(svg), `${name}: no ground`);
    for (const re of [/var\(/, /url\(/, /@import/, /<script/i, /<foreignObject/i, /<image/i, /\shref=/i, /\son\w+=/i]) {
      assert.ok(!re.test(svg), `${name}: ${re}`);
    }
    // An <img> is read as XML: every attribute has a value, every tag is closed, no bare ampersand.
    const open = [];
    const markup = svg.replace(/<!--[\s\S]*?-->/g, '');
    for (const [tag, end, element, rest] of markup.matchAll(/<(\/?)([A-Za-z]+)([^>]*)>/g)) {
      if (end) assert.equal(open.pop(), element, `${name}: ${tag}`);
      else {
        assert.match(rest, /^(\s+[\w:-]+="[^"<]*")*\s*\/?$/, `${name}: ${tag}`);
        if (!rest.endsWith('/')) open.push(element);
      }
    }
    assert.deepEqual(open, [], `${name}: a tag is not closed`);
    assert.ok(!/&(?!(?:amp|lt|gt|quot);)/.test(markup), `${name}: a bare ampersand`);
  }
});

test('every class of a picture has its style in the picture', () => {
  for (const name of names) {
    const svg = standalone(figures[name]);
    const style = /<style>([\s\S]*?)<\/style>/.exec(svg)[1];
    const defined = new Set([...style.matchAll(/\.([A-Za-z][\w-]*)/g)].map((m) => m[1]));
    const used = new Set([...svg.matchAll(/class="([^"]*)"/g)].flatMap((m) => m[1].split(/\s+/)));
    for (const c of used) assert.ok(defined.has(c), `${name}: class "${c}" has no style`);
  }
});

test('every picture on a page has an alternative text that is not its caption, and a caption under it', () => {
  for (const p of placed) {
    const at = `docs/${p.page}:${p.line}`;
    assert.ok(p.alt.trim().split(/\s+/).length >= 8, `${at}: the alternative text is too short to say what is drawn`);
    assert.ok(p.caption && !/^(#|!|\||[-*] )/.test(p.caption), `${at}: no caption under the picture`);
    assert.notEqual(p.alt.trim(), p.caption.trim(), `${at}: the alternative text repeats the caption`);
  }
});
