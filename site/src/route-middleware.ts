// Drops the table of contents from a page with fewer than two headings: the
// "On this page" list would only list the page title. A page with `tableOfContents: false` has no
// table of contents to begin with.
//
// The "Edit page" link of a page is its own `editUrl`: the copy of a page in src/content/docs has
// the address of its file in docs/ in its front matter (site/scripts/sync-content.mjs), so nothing
// is rewritten here. site/scripts/check-edit-links.mjs checks the result in the built site.
import { defineRouteMiddleware } from '@astrojs/starlight/route-data';
// The three files of the first paint (the text, the headings, the mono face): a preload, so that the
// system font is not seen for a moment before the swap. Same origin, so the Content-Security-Policy
// needs no change. Vite gives each its hashed address under /_astro/.
import sansRegular from './assets/fonts/IBMPlexSans-Regular-Latin1.woff2?url';
import sansSemiBold from './assets/fonts/IBMPlexSans-SemiBold-Latin1.woff2?url';
import monoSemiBold from './assets/fonts/IBMPlexMono-SemiBold-Latin1.woff2?url';
// The side list belongs to the section of the page: the sidebar of astro.config.mjs holds the groups of
// every section, and each page keeps the groups of its own (site/lib/menu.mjs).
import { SECTIONS, TRY_IT, sectionOf } from '../lib/menu.mjs';
const PRELOAD = [sansRegular, sansSemiBold, monoSemiBold];

type TocItem = { children?: TocItem[] };

// Headings in the table of contents, not counting the first entry Starlight adds
// for the page title ("Overview").
const countHeadings = (items: TocItem[]): number =>
  items.reduce((n, item) => n + 1 + countHeadings(item.children ?? []), 0);

export const onRequest = defineRouteMiddleware((context) => {
  const route = context.locals.starlightRoute;
  for (const href of PRELOAD) route.head.push({ tag: 'link', attrs: { rel: 'preload', as: 'font', type: 'font/woff2', href, crossorigin: 'anonymous' }, content: '' });
  if (route.toc && countHeadings(route.toc.items.slice(1)) < 2) {
    route.toc = undefined;
  }
  const section = sectionOf(context.url.pathname.replace(/\/?$/, '/'));
  if (!section) return;
  const labels = new Set<string>(SECTIONS[section as keyof typeof SECTIONS].map((group) => group.label));
  route.sidebar = route.sidebar.filter((entry) => labels.has(entry.label));
  // "Previous" and "next" stay in the section. "Try it" is an app, not a page to read on to.
  const links = route.sidebar.flatMap((entry) => (entry.type === 'group' ? entry.entries : [entry])).filter((entry) => entry.type === 'link' && entry.href !== TRY_IT);
  const at = links.findIndex((entry) => entry.type === 'link' && entry.isCurrent);
  const { prev, next } = route.entry.data;
  const link = (i: number) => (at === -1 ? undefined : (links[i] as typeof route.pagination.prev));
  route.pagination = { prev: prev === false ? undefined : link(at - 1), next: next === false ? undefined : link(at + 1) };
});
