// Which links the link validator (starlight-links-validator, set up in astro.config.mjs) does not
// check. Plain Node, no dependency beyond node:path and node:url. The plugin calls the function
// for every link it finds, with the absolute path of the file that holds the link and the link as
// authored; a true answer skips the link.
import { dirname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TRY_IT } from './menu.mjs';

/**
 * The folder of the decision records, docs/decisions/ of the repository, as an absolute path. It is
 * worked out from the place of this file (site/lib/), not from the working directory.
 */
export const RECORDS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'docs', 'decisions');

/**
 * Is this link, or the file that holds it, outside what the validator checks?
 *
 * 1. A file inside the folder of the decision records. The records are read as a collection of
 *    their own for the status page (src/content.config.ts) and have no page, so their links are not
 *    links of the site; nothing resolves them and nothing should. A link from a page TO a record's
 *    old address is not skipped: it is a link of that page.
 * 2. Five links of the site that the validator cannot see a page behind (the link is matched as
 *    authored, with its query string removed):
 *      '/'          the start page, which the validator does not list as a page;
 *      '/status/'   the status page, generated in src/pages (a custom page the validator cannot see);
 *      '/status/#…' a case page's link to its table on the status page: the validator matches the
 *                   raw link, so the form with an anchor needs its own rule;
 *      '/try/'      "Try it", the app with made-up cards, built by `just ui-try-site` into public/try,
 *                   so no page of the site is its source;
 *      '/try/…'     anything below it.
 *    The address of the old demo, '/demo/', is not skipped: it is only a forward now, so a page that
 *    links it fails the build.
 *
 * `recordsDir` is a parameter so that a test can use a made-up folder.
 */
export function excludeFromLinkCheck({ file, link } = {}, recordsDir = RECORDS_DIR) {
  // The folder path plus a separator: a sibling such as docs/decisions-old/ is not a record.
  if (typeof file === 'string' && file !== '' && resolve(file).startsWith(recordsDir + sep)) return true;

  if (typeof link !== 'string') return false;
  const query = link.indexOf('?');
  const path = query === -1 ? link : link.slice(0, query);
  return path === '/' || path === '/status/' || path.startsWith('/status/#') || path.startsWith(TRY_IT);
}
