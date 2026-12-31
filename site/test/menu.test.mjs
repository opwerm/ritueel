// The five entries and their side lists (site/lib/menu.mjs), the guides that are read at the tag of
// the release (site/lib/published.mjs) and the short page of the commands (docs/reference/commands.md).
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { githubHeadingIds } from '../lib/headings.mjs';
import { MENU, SECTIONS, TRY_IT, sectionOf } from '../lib/menu.mjs';
import { resolveLink } from '../lib/links.mjs';
import { GUIDES_AT_TAG, TAG, addressOf, publishedDocs, repoRoot } from '../lib/published.mjs';

const root = repoRoot();
const doc = (file) => readFileSync(join(root, 'docs', file), 'utf8');
// A guide of GUIDES_AT_TAG that a relative link names, or undefined.
const guideOf = (href) => GUIDES_AT_TAG.find((f) => f.split('/').pop() === href.split('#')[0].split('/').pop());

test('the five entries, in this order', () => {
  assert.deepEqual(MENU.map((e) => e.label), ['Guides', 'Understand', 'Try it', 'Status', 'About']);
  assert.equal(MENU[2].href, TRY_IT);
});

test('every page of a side list is built, and stands in the section of its address', () => {
  const built = publishedDocs(root).map(addressOf);
  for (const [section, groups] of Object.entries(SECTIONS)) {
    for (const item of groups.flatMap((g) => g.items)) {
      const address = item.slug ? `/${item.slug}/` : item.link;
      if (address === TRY_IT) continue;
      assert.ok(address === '/status/' || built.includes(address), `${address} is not built`);
      assert.equal(sectionOf(address), section, address);
    }
  }
});

test('every published page but the start page and the case pages has a section', () => {
  const alone = ['index.mdx', 'pki.md', 'sign-releases.md', 'commits.md', 'ssh.md', 'logins.md'];
  for (const file of publishedDocs(root)) {
    if (!alone.includes(file)) assert.ok(sectionOf(addressOf(file)), `${file} has no side list`);
  }
});

test('the labels of the groups are unique: the route middleware picks groups by their label', () => {
  const labels = Object.values(SECTIONS).flat().map((g) => g.label);
  assert.equal(new Set(labels).size, labels.length);
});

test('a link to a guide that is not on the site leads to the tag of the release', () => {
  const published = publishedDocs(root);
  for (const file of GUIDES_AT_TAG) {
    assert.ok(!published.includes(file), `${file} is published: take it off GUIDES_AT_TAG`);
    assert.equal(resolveLink(file, 'index.md').href, `https://github.com/opwerm/ritueel/blob/${TAG}/docs/${file}`);
  }
});

// A checkout without the tags (a shallow clone) cannot look; lychee still asks GitHub for each address.
const hasTag = spawnSync('git', ['-C', root, 'rev-parse', '-q', '--verify', `refs/tags/${TAG}`]).status === 0;

test('each of these guides, and each heading that a page links in one, is in the tag', { skip: !hasTag && `no tag ${TAG} in this clone` }, () => {
  const atTag = (file) => execFileSync('git', ['-C', root, 'show', `${TAG}:docs/${file}`], { encoding: 'utf8' });
  for (const file of GUIDES_AT_TAG) assert.ok(atTag(file).length > 0, file);
  for (const page of publishedDocs(root)) {
    for (const [, href] of doc(page).matchAll(/\]\(([^)\s]+\.md#[a-z0-9-]+)\)/g)) {
      const file = guideOf(href);
      if (file) assert.ok(githubHeadingIds(atTag(file)).has(href.split('#')[1]), `${page}: ${href} is not in ${TAG}`);
    }
  }
});

test('the pages that name such a guide say that it is on GitHub', () => {
  let seen = 0;
  for (const page of ['guides/index.md', 'commits.md', 'pki.md', 'install.md']) {
    for (const [, href, after] of doc(page).matchAll(/\]\(([^)\s]+\.md(?:#[a-z0-9-]+)?)\)(.{0,20})/g)) {
      if (!guideOf(href)) continue;
      seen++;
      assert.match(after, /^\**\)? ?\(?on GitHub/, `${page}: ${href}`);
    }
  }
  assert.ok(seen >= 12, `only ${seen} links were found`);
});

// The first cells of the tables of the short page that hold a command.
const shortPage = () => [...doc('reference/commands.md').matchAll(/^\| `([a-z][a-z -]*)` \|/gm)].map((m) => m[1]);

// The commands of "Built so far" in the full reference: the names before the first colon of each
// bullet. `revoke` has its own section there, which says that both of its forms are built.
function builtCommands() {
  const text = doc('reference/cli.md');
  const section = text.split('\n### Built so far\n')[1].split(/\n##+ /)[0];
  const names = [...section.matchAll(/^- ([^:\n]+):/gm)].flatMap((m) => [...m[1].matchAll(/`([^`]+)`/g)].map((n) => n[1]));
  if (/^### `revoke` for a person's key\n+Both forms below are built/m.test(text)) names.push('revoke');
  return names;
}

test('the short page has every command that is built, and no other', () => {
  assert.ok(builtCommands().length >= 12, builtCommands().join(', '));
  assert.deepEqual(shortPage().sort(), [...new Set(builtCommands())].sort());
});

test('a link to the full reference stays a file on GitHub, its anchor kept', () => {
  assert.equal(resolveLink('reference/cli.md#built-so-far', 'commits.md').href, 'https://github.com/opwerm/ritueel/blob/main/docs/reference/cli.md#built-so-far');
});
