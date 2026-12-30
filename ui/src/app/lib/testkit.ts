// Test help for the links into the site: which pages the site has, read from its source as plain files (site/published.txt and
// docs/), and the places in a page.
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const top = (path: string) => fileURLToPath(new URL(`../../../../${path}`, import.meta.url));

/** The files of docs/ that the site publishes. */
export const PUBLISHED: ReadonlySet<string> = new Set(
  readFileSync(top('site/published.txt'), 'utf8')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#')),
);

/** The ids of the headings of a published page, for headings of plain words and codes. */
export const placesOf = (file: string): string[] =>
  [...readFileSync(top(`docs/${file}`), 'utf8').matchAll(/^#{2,4} +(.+?) *$/gm)].map((m) =>
    (m[1] ?? '')
      .toLowerCase()
      .replace(/[^\p{L}\p{N}_ -]/gu, '')
      .replace(/ /g, '-'),
  );

/** What is wrong with a path of the site, such as `help#touch-late`; undefined when a page, and the place in it, is there. */
export function deadEnd(path: string): string | undefined {
  const [address = '', place] = path.split('#');
  if (/[?]/.test(address)) return `${path}: a query, and no page reads one`;
  const name = address.replace(/\/$/, '');
  // "Try it" is no page of the docs: it is a build of its own, which the site serves at /try/.
  if (name === 'try' && place === undefined) return existsSync(top('ui/try/index.html')) ? undefined : `${path}: no page`;
  const file = [`${name}.md`, `${name}.mdx`, `${name}/index.md`, `${name}/index.mdx`].find((f) => PUBLISHED.has(f));
  if (!file || !existsSync(top(`docs/${file}`))) return `${path}: no page`;
  return place === undefined || placesOf(file).includes(place) ? undefined : `${path}: no such place in the page`;
}
