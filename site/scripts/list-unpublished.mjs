#!/usr/bin/env node
// The site address of every file of docs/ that the site does not publish (a file that
// site/published.txt does not list), one per line. check-built.sh uses it to prove that none of
// these addresses has a page or a sitemap entry in the build.
//
//   site/scripts/list-unpublished.mjs            print the addresses
//   --root <dir>                                 use another checkout (the tests do)
import { addressOf, repoRoot, unpublishedFiles } from '../lib/published.mjs';

try {
  const args = process.argv.slice(2);
  const at = args.indexOf('--root');
  const root = at === -1 ? repoRoot() : args[at + 1];
  for (const f of unpublishedFiles(root)) console.log(addressOf(f));
} catch (e) {
  console.error(String(e.message ?? e));
  process.exit(1);
}
