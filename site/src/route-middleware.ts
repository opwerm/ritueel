// Drops the table of contents from a page with fewer than two headings: the
// "On this page" list would only list the page title. A page with `tableOfContents: false` has no
// table of contents to begin with.
//
// And it points each page's "Edit page" link at the file in the repository. Starlight builds
// the link from `editLink.baseUrl` plus the entry's path from the site directory,
// `src/content/docs/<id>.md`; that directory holds copies of the repository's docs/ pages
// (site/scripts/sync-content.mjs), so the file on GitHub is `docs/<id>.md` (or .mdx). No baseUrl
// can drop the middle of that path. A
// link set in a page's own `editUrl` is left alone; the generated pages have none.
// site/scripts/check-edit-links.mjs checks the result in the built site.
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

// The folder the docs collection is loaded from (src/content.config.ts), and where the same
// pages live in the repository.
const CONTENT_DIR = 'src/content/docs/';
const REPO_DIR = 'docs/';

export const onRequest = defineRouteMiddleware((context) => {
  const route = context.locals.starlightRoute;
  const { filePath } = route.entry;
  if (route.editUrl && typeof route.entry.data.editUrl !== 'string' && filePath.startsWith(CONTENT_DIR)) {
    const base = route.editUrl.href.slice(0, route.editUrl.href.length - filePath.length);
    route.editUrl = new URL(base + REPO_DIR + filePath.slice(CONTENT_DIR.length));
  }
  for (const href of PRELOAD) route.head.push({ tag: 'link', attrs: { rel: 'preload', as: 'font', type: 'font/woff2', href, crossorigin: 'anonymous' }, content: '' });
  if (route.toc && countHeadings(route.toc.items.slice(1)) < 2) {
    route.toc = undefined;
  }
});
