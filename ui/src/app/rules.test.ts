import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { windowPolicy } from '../../scripts/play-program';
import { AREAS, runWords, stepPage } from './areas';
import type { Run, StepKind } from './engine/types';
import { theme, WIDTHS } from './theme';

// The borders inside the app, read from its imports. src/safety.test.ts holds the rules for the whole of src/.

const APP = new URL('.', import.meta.url).pathname;
const SRC = resolve(APP, '..');

const walk = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
const files = walk(APP).filter((f) => !/\.test\.tsx?$/.test(f) && !/\/testkit\.tsx?$/.test(f));
const code = files.filter((f) => /\.tsx?$/.test(f)).map((f) => ({ file: relative(APP, f), text: strip(readFileSync(f, 'utf8')) }));

/** What a file imports: a path below src/ for a file of ours, or the name of a package. */
const importsOf = ({ file, text }: (typeof code)[number]) =>
  [...text.matchAll(/(?:^(?:import|export|\})[^;'"]*\bfrom |^import |\bimport\()'([^'\n]+)'/gm)].map(([, from = '']) => (from.startsWith('.') ? relative(SRC, resolve(APP, dirname(file), from)) : from));
const all = code.flatMap((c) => importsOf(c).map((to) => ({ file: c.file, to })));
const within = (path: string, ...folders: string[]) => folders.some((folder) => path === folder || path.startsWith(`${folder}/`));
const bad = (rule: (i: (typeof all)[number]) => boolean) => all.filter(rule).map(({ file, to }) => `${file} imports ${to}`);

describe('the borders of the app', () => {
  it('finds the files and their imports', () => {
    expect(code.length).toBeGreaterThan(40);
    expect(all.length).toBeGreaterThan(100);
  });
  it('no screen knows "Try it": only its own folder imports it', () => {
    expect(bad(({ file, to }) => within(to, 'app/try') && !within(file, 'try'))).toEqual([]);
  });
  it('only an entry gives the questions to the app: no screen imports them', () => {
    expect(bad(({ file, to }) => within(to, 'app/question') && !within(file, 'question', 'try'))).toEqual([]);
  });
  it('no screen knows the engine of the program: only its own folder imports it', () => {
    expect(bad(({ file, to }) => within(to, 'app/program') && !within(file, 'program'))).toEqual([]);
    expect(all.some(({ file, to }) => within(file, 'program') && within(to, 'app/App'))).toBe(true);
  });
  it('only an engine reads the lists of the program', () => {
    expect(bad(({ file, to }) => within(to, 'app/lists', 'guide', 'gen') && !within(file, 'lists', 'try'))).toEqual([]);
  });
  it('takes one file from the old page, and that one stays', () => {
    expect(bad(({ to }) => within(to, 'screens', 'ui', 'api', 'fixtures', 'theme', 'lib') && to !== 'lib/safe')).toEqual([]);
  });
  it('needs three packages, and the parts of Material UI', () => {
    const packages = new Set(all.map(({ to }) => to).filter((to) => !/^(app|lib|guide|gen)(\/|$)/.test(to)));
    expect([...packages].filter((to) => !to.startsWith('@mui/material/')).sort()).toEqual(['@bufbuild/protobuf', 'react', 'react-dom/client']);
  });
  it('no area imports another area, except the shared steps of the first one', () => {
    expect(
      bad(({ file, to }) => {
        const [folder, area] = file.split('/');
        const other = to.match(/^app\/areas\/([^/]+)/)?.[1];
        return folder === 'areas' && !!other && statSync(join(APP, 'areas', other), { throwIfNoEntry: false })?.isDirectory() === true && other !== area && other !== 'first' && file !== 'areas/index.ts';
      }),
    ).toEqual([]);
  });
});

describe('secrets and storage', () => {
  it('only the folder of the questions has a field for a secret', () => {
    expect(code.filter(({ file, text }) => /['"]password['"]/.test(text) && !within(file, 'question')).map((c) => c.file)).toEqual([]);
    expect(code.some(({ file, text }) => within(file, 'question') && /'password'/.test(text))).toBe(true);
  });
  it('a question keeps no typed word in a state: its fields have no value and no default', () => {
    for (const { file, text } of code.filter((c) => within(c.file, 'question', 'ui'))) expect(text, file).not.toMatch(/\bdefaultValue=/);
    expect(code.filter((c) => within(c.file, 'question')).some((c) => /\bvalue=\{/.test(c.text))).toBe(false);
  });
  it('one file stores one thing: light or dark', () => {
    expect(code.filter(({ text }) => /\b(localStorage|sessionStorage|indexedDB|caches|cookie)\b/.test(text)).map((c) => c.file)).toEqual(['try/light.ts']);
  });
  it('nothing is written to the console', () => {
    expect(code.filter(({ text }) => /\bconsole\s*\./.test(text)).map((c) => c.file)).toEqual([]);
  });
  it('nothing sets an inline style: the look is in the theme and in Tailwind classes', () => {
    expect(code.filter(({ text }) => /\bstyle=/.test(text)).map((c) => c.file)).toEqual([]);
  });
});

/** The two entry pages, and what each may connect to: "Try it" to nothing, the page of the program to ritueel. */
const ENTRIES = [
  ['try', "connect-src 'none'"],
  ['program', "connect-src 'self'"],
] as const;
for (const [entry, connects] of ENTRIES) {
  describe(`the entry page of ${entry}`, () => {
    const html = readFileSync(new URL(`../../${entry}/index.html`, import.meta.url), 'utf8');
    it(`has ${connects}, no inline script and no form that is sent. Only a style may stand in the page, for Material UI`, () => {
      const policy = html.match(/content="(default-src[^"]*)"/)?.[1] ?? '';
      for (const rule of ["default-src 'none'", "script-src 'self'", "style-src 'self' 'unsafe-inline'", connects, "form-action 'none'", "base-uri 'none'"]) {
        expect(policy.split('; ')).toContain(rule);
      }
      expect(policy.match(/unsafe/g)).toHaveLength(1);
      expect(html).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/);
      expect(html).not.toMatch(/(src|href)="(https?:)?\/\//);
    });
  });
}

describe('the page of the program', () => {
  const html = readFileSync(new URL('../../program/index.html', import.meta.url), 'utf8');
  it('says nothing of "Try it"', () => {
    expect(html).not.toMatch(/try|made-up/i);
  });
  it('allows nothing that the window forbids (internal/window/serve.go)', () => {
    const rules = (policy: string) => new Map(policy.split('; ').map((rule) => [rule.split(' ')[0] ?? '', rule.split(' ').slice(1)]));
    const own = rules(html.match(/content="(default-src[^"]*)"/)?.[1] ?? '');
    const sent = rules(windowPolicy());
    for (const [name, allowed] of own) {
      if (allowed.join() === "'none'") continue;
      expect(sent.get(name), name).toEqual(allowed);
    }
    expect(sent.get('sandbox')).toContain('allow-scripts');
  });
});

describe('the styles', () => {
  const css = files.filter((f) => f.endsWith('.css')).map((f) => [relative(APP, f), readFileSync(f, 'utf8')] as const);
  it('have no text below 12 px', () => {
    const small = css.flatMap(([file, text]) =>
      [...text.matchAll(/font(?:-size)?\s*:[^;}]*?(\d*\.?\d+)(px|rem)/g)].filter(([, size, unit]) => Number(size) * (unit === 'rem' ? 16 : 1) < 12).map(([found]) => `${file}: ${found}`),
    );
    expect(small).toEqual([]);
  });
  it('have no text size of the theme below 12 px', () => {
    const sizes = Object.values(theme.textSize).map((size) => Number.parseFloat(size) * 16);
    expect(sizes.length).toBeGreaterThan(3);
    expect(Math.min(...sizes)).toBeGreaterThanOrEqual(12);
  });
  it('load nothing but Tailwind, which the build puts into the file', () => {
    for (const [file, text] of css) expect(text.replace("@import 'tailwindcss' source(none);", ''), file).not.toMatch(/@import|url\((?!['"]?data:)/);
  });
  it('are three files: Tailwind, the drawings, and the strip of "Try it"', () => {
    expect(css.map(([file]) => file).sort()).toEqual(['draw/draw.css', 'look.css', 'try/bar.css']);
  });
  it('change at the same widths in the theme and in Tailwind', () => {
    const [, look = ''] = css.find(([file]) => file === 'look.css') ?? [];
    const steps = Object.fromEntries([...look.matchAll(/--breakpoint-(\w+): (\d+)px/g)].map(([, name, px]) => [name, Number(px)]));
    expect(steps).toEqual(WIDTHS);
  });
});

describe('the areas', () => {
  it('the shared steps have their pages, and the first steps with touches have their words', () => {
    const kinds: StepKind[] = ['old-key', 'who', 'passphrase', 'new-card', 'end-places', 'yes', 'touch', 'files'];
    for (const kind of kinds) expect(stepPage(kind), kind).toBeDefined();
    const runs: Run[] = ['main-keys', 'day-keys'];
    for (const run of runs) expect(runWords(run), run).toBeDefined();
  });
  it('no two areas bring the same page, step or line', () => {
    for (const part of ['steps', 'runs', 'pages', 'left', 'choices'] as const) {
      const names = Object.values(AREAS).flatMap((a) => Object.keys(a[part]));
      expect(new Set(names).size, part).toBe(names.length);
    }
  });
});
