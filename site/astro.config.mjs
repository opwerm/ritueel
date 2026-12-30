import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';
import { partsMdastPlugin } from './lib/parts.mjs';
import { excludeFromLinkCheck } from './lib/link-check.mjs';
import { SECTIONS } from './lib/menu.mjs';
import { EDIT_BASE } from './lib/published.mjs';

// The links between pages are not resolved here. A page of docs/ links a file by a path relative to
// itself, and the sync script (site/scripts/sync-content.mjs, with site/lib/links.mjs) writes the
// address the site needs into the copy before the build: the page's address, or the file on GitHub
// when the file is not published. What this config adds to the Markdown processor is only the
// wrapping of the sections of a page, below.

// A page with `flow: rows` or `flow: landing` in its entry of site/pages.mjs (so in the front
// matter of its copy) gets its sections wrapped, for the rows of the wide layout and for the
// blocks of a case page (site/lib/parts.mjs). Astro 7 renders Markdown with Satteri, so the rule is
// an mdast plugin of the Markdown processor.
const docsParts = {
  name: 'ritueel-docs-parts',
  hooks: {
    'astro:config:setup': ({ config }) => {
      const processor = config.markdown?.processor;
      if (!processor || processor.name !== 'satteri' || !Array.isArray(processor.options?.mdastPlugins)) {
        throw new Error('ritueel-docs-parts: the Markdown processor is not satteri; see site/lib/parts.mjs');
      }
      processor.options.mdastPlugins.push(() => partsMdastPlugin);
    },
  },
};

// The syntax colours of a code block (Starlight's default themes) have blues, purples and teal; the
// site has one green accent and neutral greys (src/styles/theme.css). A colour in the blue to purple
// range (hue 165 to 300 degrees, and not grey) becomes the accent green of the theme's own kind; the
// other colours of a token (greys, amber, red) are kept. Only the code blocks of the hand-off
// contract page are affected today. The green is the accent of theme.css (its night and its day
// value): the line below repeats them, because the highlighter works on values, not on variables.
const CODE_ACCENT = { dark: '#3dd68c', light: '#07603f' };
function codeSyntaxColours(theme) {
  for (const rule of theme.settings ?? []) {
    const fg = rule.settings?.foreground;
    const m = typeof fg === 'string' ? /^#([0-9a-f]{6})/i.exec(fg) : null;
    if (!m) continue;
    const [r, g, b] = [0, 2, 4].map((i) => parseInt(m[1].slice(i, i + 2), 16) / 255);
    const max = Math.max(r, g, b);
    const min = Math.min(r, g, b);
    const d = max - min;
    if (d === 0) continue;
    const l = (max + min) / 2;
    const sat = d / (1 - Math.abs(2 * l - 1));
    const hue = (max === r ? ((g - b) / d) % 6 : max === g ? (b - r) / d + 2 : (r - g) / d + 4) * 60;
    const h = (hue + 360) % 360;
    if (sat > 0.15 && h >= 165 && h <= 300) rule.settings.foreground = rule.scope ? CODE_ACCENT[theme.type === 'light' ? 'light' : 'dark'] : theme.type === 'light' ? '#262626' : '#d4d4d4';
  }
  // The plain text of a block is neutral, not the slate of the default themes.
  if (theme.colors?.['editor.foreground']) theme.colors['editor.foreground'] = theme.type === 'light' ? '#262626' : '#d4d4d4';
  return theme;
}

// https://ritueel.id. The custom domain and its DNS are managed outside this repository; the
// site is static and is served from the root by a Cloudflare Worker with static assets
// (site/wrangler.jsonc).
export default defineConfig({
  site: 'https://ritueel.id',
  trailingSlash: 'always',
  prefetch: { prefetchAll: true, defaultStrategy: 'hover' },
  // Astro inlines a bundled script under 4 KB into the page, which would need its hash in the
  // Content-Security-Policy; the status page's live script (src/scripts/status-live.ts) must stay a
  // file of this site that `script-src 'self'` covers, so nothing is inlined.
  vite: { build: { assetsInlineLimit: 0 } },
  integrations: [
    docsParts,
    starlight({
      title: 'ritueel',
      description:
        'ritueel teaches how to keep the root of a PKI and the primary key of OpenPGP safe, and plans tools that simplify the ceremonies. Open source, taught in the open.',
      favicon: '/favicon.svg',
      // The mark is decorative: the name stands beside it.
      logo: { dark: './src/assets/ritueel-mark-dark.svg', light: './src/assets/ritueel-mark-light.svg', alt: '' },
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/opwerm/ritueel' }],
      // Each page of docs/ names its own edit link in its front matter (site/scripts/sync-content.mjs);
      // the base is the same one, from site/lib/published.mjs.
      editLink: { baseUrl: EDIT_BASE },
      lastUpdated: false,
      // The 404 page is src/pages/404.astro.
      disable404Route: true,
      head: [
        { tag: 'meta', attrs: { property: 'og:site_name', content: 'ritueel' } },
        { tag: 'meta', attrs: { property: 'og:type', content: 'website' } },
      ],
      // The look is Starlight's own: its parts and templates, with the colours and the fonts set through
      // its variables (theme.css, fonts.css). site.css holds the few rules a page is broken without,
      // each with its reason. Three parts of Starlight are ours: the name in the header has the five entries
      // of the site beside it, the menu of a phone shows them first, and the footer says which release it is
      // and who maintains the project where a date of the last update would stand.
      components: { SiteTitle: './src/components/SiteTitle.astro', Sidebar: './src/components/Sidebar.astro', LastUpdated: './src/components/LastUpdated.astro' },
      expressiveCode: { customizeTheme: codeSyntaxColours },
      customCss: ['./src/styles/theme.css', './src/styles/fonts.css', './src/styles/site.css'],
      routeMiddleware: './src/route-middleware.ts',
      // The groups of the side lists of every section (site/lib/menu.mjs); the route middleware shows on
      // each page only those of its section. The pages are those of site/published.txt and the aliases of
      // site/lib/published.mjs; a slug that is not built fails the build. The start page and the hand-off
      // contract are in no list; the design page links the contract.
      sidebar: Object.values(SECTIONS)
        .flat()
        .map((group) => ({ ...group, collapsed: false })),
      plugins: [
        // Fails the build on a broken internal link or anchor of a published page. The sync
        // resolves every link when it copies a page, so a copy holds site addresses and addresses
        // on GitHub, never a relative path; a relative link that is left fails the build
        // (errorOnRelativeLinks). The decision records have no page, so a left-over link to one of
        // their addresses fails the build. The status page is generated in src/pages (a custom page
        // the validator cannot see); the demo of the local page (/demo/) is built by `just ui-demo` into
        // public/demo, so no page of the site is its source; site/scripts/check-built.sh checks that
        // the status page is built.
        starlightLinksValidator({
          errorOnRelativeLinks: true,
          // The decision records are read as a collection for the status page and have no page, so
          // their own links are not links of the site and the validator skips them; a link from a
          // page TO a record's old address still fails the build. The skipped links of the site
          // ('/', '/status/', '/status/#...', '/demo/...') are explained in site/lib/link-check.mjs.
          exclude: excludeFromLinkCheck,
        }),
      ],
    }),
  ],
});
