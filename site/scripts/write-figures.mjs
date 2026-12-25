#!/usr/bin/env node
// Writes the figures of the pages that are read on GitHub as picture files, docs/figures/<name>.svg.
//
// The site draws a figure as inline SVG in the colours of its theme (site/src/components/Figure.astro).
// GitHub shows no component, so a page of docs/ that is not on the site places a picture instead:
//   ![What is drawn](../figures/root-card.svg)
// The list of the figures is those pictures: the script looks for them in docs/**/*.md.
//
// Each file stands alone: it carries its own colours and a plain light ground. So it is a light sheet
// in both themes of GitHub, and every contrast is the one the light theme of the site was checked for.
// The other way, a media query for the dark theme, follows the system and not the theme chosen on GitHub.
// The colours and the styles are read from site/src/styles, so there is no second copy of them. A strip
// keeps its panels and their captions in one picture; a layout gives its wide drawing.
//
// site/test/write-figures.test.mjs fails when a committed file is not what this script makes.
//
// usage: site/scripts/write-figures.mjs
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join, posix } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { esc } from '../figures/draw.mjs';
import { figures } from '../figures/index.mjs';
import { docsFiles, repoRoot } from '../lib/published.mjs';

const STYLES = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'styles');
const GROUND = '#ffffff';
const MARGIN = 12;
const COLUMNS = 3;
const GAP = 16;
const LINE = 17; // the line height of a panel's caption
const CHARS = 40; // a line of a caption: 280 units hold 40 characters of 13px in a wide system font too

const css = (name) => readFileSync(join(STYLES, name), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');

/** The variables of the site's light theme: the `:root` block of theme.css with the light block over it. */
function lightVariables() {
  const vars = new Map();
  for (const [, selector, body] of css('theme.css').matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    if (![':root', ":root[data-theme='light']"].includes(selector.trim())) continue;
    for (const [, name, value] of body.matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)) vars.set(name, value.trim());
  }
  return vars;
}

/** `value` with every var() replaced; a variable that is not set gives its fallback, or an error. */
function resolveVars(value, vars) {
  let out = value;
  while (out.includes('var(')) {
    const next = out.replace(/var\((--[\w-]+)(?:\s*,\s*([^()]*))?\)/g, (all, name, fallback) => {
      const found = vars.get(name) ?? fallback;
      if (found === undefined) throw new Error(`write-figures: ${name} is not set in theme.css`);
      return found;
    });
    if (next === out) throw new Error(`write-figures: cannot resolve ${value}`);
    out = next;
  }
  return out;
}

/** The rules of figures.css that the drawing `inner` uses, without the `.fig` in front, in plain colours. */
function stylesFor(inner) {
  const vars = lightVariables();
  const used = new Set([...inner.matchAll(/class="([^"]*)"/g)].flatMap((m) => m[1].split(/\s+/)));
  const rules = [`svg { color: ${resolveVars('var(--sl-color-gray-1)', vars)}; }`];
  for (const [, selector, body] of css('figures.css').matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const m = /^\.fig (text|(?:\.[\w-]+)+)$/.exec(selector.trim());
    if (!m) continue;
    if (m[1] !== 'text' && !m[1].slice(1).split('.').every((c) => used.has(c))) continue;
    rules.push(`${m[1]} { ${resolveVars(body.trim().replace(/\s+/g, ' '), vars)} }`);
  }
  return rules.join('\n');
}

/** A drawing taken apart: its size, its label (still escaped) and what is in it. */
function parts(svg) {
  const m = /^<svg[^>]* viewBox="0 0 (\d+) (\d+)"[^>]* aria-label="([^"]*)"[^>]*>([\s\S]*)<\/svg>$/.exec(svg);
  if (!m) throw new Error('write-figures: a drawing that svgBox did not make');
  return { w: Number(m[1]), h: Number(m[2]), label: m[3], inner: m[4] };
}

const place = (x, y, d) => `<svg x="${x}" y="${y}" width="${d.w}" height="${d.h}" viewBox="0 0 ${d.w} ${d.h}">${d.inner}</svg>`;

/** `text` in lines of at most CHARS characters, broken at spaces. */
function wrap(text) {
  const lines = [''];
  for (const word of text.split(/\s+/)) {
    const last = lines[lines.length - 1];
    if (last && last.length + 1 + word.length > CHARS) lines.push(word);
    else lines[lines.length - 1] = last ? `${last} ${word}` : word;
  }
  return lines;
}

/** The panels of a strip in rows of three, each with its number, title and caption under it. */
function strip(panels) {
  const items = panels.map((p) => ({ ...parts(p.svg), title: `${p.n} ${p.title}`, lines: wrap(p.caption) }));
  const { w, h } = items[0];
  const out = [];
  let y = MARGIN;
  for (let i = 0; i < items.length; i += COLUMNS) {
    const row = items.slice(i, i + COLUMNS);
    row.forEach((item, c) => {
      const x = MARGIN + c * (w + GAP);
      const top = y + h + LINE + 3;
      out.push(place(x, y, item), `<text class="t t-b" x="${x + 4}" y="${top}">${esc(item.title)}</text>`);
      item.lines.forEach((l, n) => out.push(`<text class="t" x="${x + 4}" y="${top + (n + 1) * LINE}">${esc(l)}</text>`));
    });
    y += h + LINE * (1 + Math.max(...row.map((item) => item.lines.length))) + GAP + 6;
  }
  const columns = Math.min(COLUMNS, items.length);
  return { w: 2 * MARGIN + columns * w + (columns - 1) * GAP, h: y - GAP + MARGIN, body: out.join('\n') };
}

/** The text of docs/figures/<fig.id>.svg. */
export function standalone(fig) {
  let sheet;
  let label;
  if (fig.kind === 'strip') {
    sheet = strip(fig.panels);
    label = esc(fig.label).replace(/"/g, '&quot;');
  } else {
    const d = parts(fig.kind === 'layout' ? fig.wide : fig.svg);
    sheet = { w: d.w + 2 * MARGIN, h: d.h + 2 * MARGIN, body: place(MARGIN, MARGIN, d) };
    label = d.label;
  }
  const { w, h, body } = sheet;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" role="img" aria-label="${label}">
<!-- Made by site/scripts/write-figures.mjs from site/figures/${fig.id}.mjs. Change the module and run the script; do not edit this file. -->
<style>
${stylesFor(body)}
</style>
<rect width="${w}" height="${h}" rx="8" fill="${GROUND}"/>
${body}
</svg>
`;
}

/**
 * The pictures of docs/figures/ that the Markdown pages of docs/ place, in page order:
 * [{ page, line, alt, name, caption }]. `caption` is the first line of text under the picture. A picture
 * between backticks is an example and not counted.
 */
export function placedFigures(root = repoRoot()) {
  const out = [];
  for (const page of docsFiles(root).filter((f) => f.endsWith('.md'))) {
    const lines = readFileSync(join(root, 'docs', page), 'utf8').split('\n');
    lines.forEach((text, i) => {
      for (const [, alt, target] of text.replace(/`[^`]*`/g, '').matchAll(/!\[([^\]]*)\]\(([^)\s]+\.svg)\)/g)) {
        const m = /^figures\/([\w-]+)\.svg$/.exec(posix.join(posix.dirname(page), target));
        if (m) out.push({ page, line: i + 1, alt, name: m[1], caption: lines.slice(i + 1).find((l) => l.trim() !== '') ?? '' });
      }
    });
  }
  return out;
}

/** The files of docs/figures/, sorted. */
export function figureFiles(root = repoRoot()) {
  const dir = join(root, 'docs', 'figures');
  return existsSync(dir) ? readdirSync(dir).sort() : [];
}

function main() {
  const root = repoRoot();
  const names = [...new Set(placedFigures(root).map((p) => p.name))].sort();
  if (names.length === 0) throw new Error('write-figures: no page of docs/ places a picture of docs/figures/');
  mkdirSync(join(root, 'docs', 'figures'), { recursive: true });
  for (const name of names) {
    if (!figures[name]) throw new Error(`write-figures: no figure named "${name}" in site/figures/index.mjs`);
    writeFileSync(join(root, 'docs', 'figures', `${name}.svg`), standalone(figures[name]));
    console.log(`docs/figures/${name}.svg`);
  }
  const stale = figureFiles(root).filter((f) => !names.includes(f.replace(/\.svg$/, '')));
  if (stale.length > 0) throw new Error(`write-figures: no page places ${stale.join(', ')} of docs/figures/; delete it`);
}

if (process.argv[1] && pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url) {
  try {
    main();
  } catch (e) {
    console.error(String(e.message ?? e));
    process.exit(1);
  }
}
