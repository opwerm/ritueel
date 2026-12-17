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
});
